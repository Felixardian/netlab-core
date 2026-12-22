// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub fn new(mut options: Options) -> Arc<Self> {
        // Phase 2b: resolve certificate_provider/acme
        // definitions to registry keys and inject into the
        // common TLS fields; tls reads only the injected key.
        for tls in options.all_inbound_tls_mut() {
            if let Some(reference) = &tls.certificate_provider {
                tls.inner.certificate_provider_key = Some(match reference {
                    option::CertificateProviderRef::Tag(tag) => tag.clone(),
                    option::CertificateProviderRef::Inline(provider) => {
                        crate::cert_provider::inline_key(provider)
                    }
                });
            }
            if let Some(provider) = &tls.acme {
                tls.inner.acme_provider_key = Some(crate::cert_provider::inline_key(provider));
            }
        }
        let urltest = Self::build_urltest_states(&options);
        let loadbalance = Self::build_loadbalance_states(&options);
        // log/log.go New: build logger from log options; a bad
        // output path fails startup (start_services), not silently.
        let observable = options
            .experimental
            .clash_api
            .as_ref()
            .is_some_and(|api| api.external_controller.is_some())
            || options.services.iter().any(|svc| svc.service_type == "api");
        let (logger, logger_error) = match common::Logger::new(
            options.log.disabled,
            options.log.level.as_deref(),
            options.log.output.as_deref(),
            options.log.timestamp,
            observable,
        ) {
            Ok(logger) => (Arc::new(logger), None),
            Err(e) => (
                Arc::new(common::Logger::capture(common::LogLevel::Trace)),
                Some(e),
            ),
        };
        // experimental/clashmode: default mode + mode list from
        // route/DNS rule clash_mode conditions.
        let (clash_mode, mode_list) = Self::initial_clash_mode(&options);
        let rule_uuids: Vec<String> = (0..options.route.rules.len())
            .map(|_| new_rule_uuid())
            .collect();
        let rule_disabled: Vec<std::sync::atomic::AtomicBool> = (0..options.route.rules.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let dns_rule_uuids: Vec<String> = (0..options.dns.rules.len())
            .map(|_| new_rule_uuid())
            .collect();
        let dns_rule_disabled: Vec<std::sync::atomic::AtomicBool> = (0..options.dns.rules.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        // route/router.go NewRouter: find_process or a
        // process-path condition => path level; an owner
        // condition => owner level. (Android with a platform
        // interface also defaults to owner upstream; here the
        // host registers the owner finder only when it can
        // answer, and gating below still requires a level, so
        // Android package matching needs a package condition or
        // find_process in config — stated deviation.)
        let static_find_process_level = if options.route.find_process {
            2
        } else {
            options
                .route
                .rules
                .iter()
                .map(rule_find_process_level)
                .chain(options.dns.rules.iter().map(dns_rule_find_process_level))
                .max()
                .unwrap_or(0)
        };
        let needs_gateway_mac = options.route.rules.iter().any(rule_needs_gateway_mac)
            || options.dns.rules.iter().any(dns_rule_needs_gateway_mac);
        // box.New: netns manager construction validates declared
        // namespaces and publishes the ResolvePath table.
        let netns_error = netns::construct_network_namespaces(&options);
        // box.New: certificate store construction (eager load
        // for non-system/custom/Android) and registration in
        // the box context, so pre-start dials (tools
        // createPreStartedClient) already verify against this
        // engine's store. A construction error is deferred to
        // start_services (new is infallible, like logger_error).
        let scope = runtime::EngineScope::new();
        let cert_store_error = {
            let logger = logger.clone();
            match tls::cert_store::CertificateStore::new(
                options.certificate.clone(),
                Some(std::sync::Arc::new(move |message: String| {
                    logger.log_tagged(common::LogLevel::Error, "certificate", message);
                })),
            ) {
                Ok(cert_store) => {
                    scope.set_cert_store(Some(cert_store));
                    None
                }
                Err(error) => Some(error.to_string()),
            }
        };
        // Phase 3c: dns domain assembled here, injected
        // below once the engine Arc exists.
        let dns_router = dns::DnsRouter::new(
            options.dns.clone(),
            options
                .inbounds
                .iter()
                .filter_map(|inbound| match &inbound.kind {
                    option::InboundKind::Tun(tun) => tun.interface_name.clone(),
                    _ => None,
                })
                .collect(),
            dns_rule_uuids,
            dns_rule_disabled,
        );
        let engine = Arc::new(Self {
            dns: dns_router,
            group: GroupState {
                selections: Mutex::new(HashMap::new()),
                manual_delays: Mutex::new(HashMap::new()),
                urltest_history: Mutex::new(HashMap::new()),
                urltest,
                loadbalance,
                group_connections: Mutex::new(HashMap::new()),
                dynamic: Mutex::new(HashMap::new()),
                dynamic_endpoints: Mutex::new(HashMap::new()),
                stale_endpoints: Mutex::new(HashSet::new()),
                providers_state: Mutex::new(HashMap::new()),
                providers_updating: Mutex::new(HashMap::new()),
                providers_started: std::sync::atomic::AtomicBool::new(false),
                providers_initial_loaded: std::sync::atomic::AtomicBool::new(false),
                providers_initial_notify: tokio::sync::Notify::new(),
                providers_cancel: Mutex::new(Arc::new(provider::ProviderCancel::new())),
                provider_ticker_resets: Mutex::new(HashMap::new()),
                provider_tasks: Mutex::new(Vec::new()),
                provider_load_error: Mutex::new(None),
            },
            route: RouteState {
                geo_db: Mutex::new(geo::GeoDb::load(
                    options
                        .route
                        .geoip
                        .as_ref()
                        .map(|g| g.path.as_deref().unwrap_or("geoip.db")),
                    options
                        .route
                        .geosite
                        .as_ref()
                        .map(|g| g.path.as_deref().unwrap_or("geosite.db")),
                )),
                rule_sets_state: Mutex::new(HashMap::new()),
                rule_sets_started: Mutex::new(false),
                rule_sets_generation: Mutex::new(0),
                rule_set_loops: Mutex::new(HashMap::new()),
                rule_sets_cancel: Mutex::new(Arc::new(tokio::sync::Notify::new())),
                rule_sets_fetch_locks: Mutex::new(HashMap::new()),
                host_environment: Mutex::new(common::HostEnvironment::default()),
                reject_triggers: Mutex::new(HashMap::new()),
                rule_uuids,
                rule_disabled,
                static_find_process_level,
                rule_set_find_process_level: std::sync::atomic::AtomicU8::new(0),
                needs_gateway_mac,
            },
            tunnel: TunnelState {
                udp_sessions: Arc::new(udp::UdpSessions::new()),
                connections: Mutex::new(HashMap::new()),
                connection_seq: AtomicU64::new(0),
                traffic_up: Arc::new(AtomicU64::new(0)),
                traffic_down: Arc::new(AtomicU64::new(0)),
                stats_counters: Mutex::new(HashMap::new()),
                recent_connections: Mutex::new(std::collections::VecDeque::new()),
                bridge_ports: Mutex::new(HashMap::new()),
                bridge_started: Mutex::new(false),
            },
            proto_cache: ProtoCacheState {
                anytls_clients: Mutex::new(HashMap::new()),
                mux_clients: Mutex::new(HashMap::new()),
                vless_encryption: Mutex::new(HashMap::new()),
                vless_decryption: Mutex::new(HashMap::new()),
                ssh_clients: Mutex::new(HashMap::new()),
                snell_clients: Mutex::new(HashMap::new()),
                tor_clients: tokio::sync::Mutex::new(HashMap::new()),
                naive_clients: Mutex::new(HashMap::new()),
                quic_clients: Mutex::new(HashMap::new()),
                wg_clients: tokio::sync::Mutex::new(HashMap::new()),
                tailscale_nodes: Mutex::new(HashMap::new()),
            },
            http_client: http_client::HttpClientState::new(),
            service: ServiceState {
                clash_mode: Mutex::new(clash_mode),
                mode_list,
                cache_file: Mutex::new(None),
                services_started: Mutex::new(false),
                clash_api_addr: Mutex::new(None),
                ntp_status: Mutex::new(services::NtpStatus::default()),
                ntp_close: Mutex::new(None),
                service_addrs: Mutex::new(HashMap::new()),
                ssm_states: Mutex::new(HashMap::new()),
                oom_state: Arc::new(service_runtime::OomState::default()),
                credential_proxy_upstream: Mutex::new(HashMap::new()),
                endpoint_status: Mutex::new(HashMap::new()),
                vpn_auth_brokers: Mutex::new(HashMap::new()),
                usbip_dynamic: Mutex::new(HashMap::new()),
                observability: Mutex::new(None),
                restart_in_progress: AtomicBool::new(false),
                external_ui_state: Mutex::new(services::ExternalUiState::default()),
                external_ui_lock: tokio::sync::Mutex::new(()),
            },
            platform: PlatformState {
                netns_error: Mutex::new(netns_error),
                netns_holder_args: Mutex::new(Vec::new()),
                netns_holders: Mutex::new(Vec::new()),
                netns_started: Mutex::new(false),
                system_proxies: Mutex::new(Vec::new()),
                owner_finder: Mutex::new(None),
                owner_cache: Mutex::new(HashMap::new()),
            },
            weak: Mutex::new(std::sync::Weak::new()),
            options,
            scope,
            cert_store_error: Mutex::new(cert_store_error),
            logger,
            logger_error: Mutex::new(logger_error),
            started_at: service_runtime::unix_now(),
            platform_host: AtomicBool::new(false),
            config_reload_checker: Mutex::new(None),
            config_reload_notify: Arc::new(tokio::sync::Notify::new()),
            clash_mode_hook: Mutex::new(None),
            select_hook: Mutex::new(None),
        });
        *engine.weak.lock().unwrap() = Arc::downgrade(&engine);
        // Install the dns host contract before the engine is
        // handed out (adapter::DnsContext + route conditions
        // matcher; both weak, the engine owns the router).
        {
            let ctx: Arc<dyn adapter::DnsContext> = engine.clone();
            let weak_engine = Arc::downgrade(&engine);
            engine.dns.set_context(
                Arc::downgrade(&ctx),
                Arc::new(move |conditions, target, match_source| {
                    weak_engine.upgrade().is_some_and(|engine| {
                        engine.conditions_match(conditions, target, match_source)
                    })
                }),
            );
        }
        // Inline providers hold their nodes from construction
        // (provider/local/lcoal.go NewProviderInline UpdateNodes).
        engine.load_inline_providers();
        engine.load_inline_rule_sets();
        engine
    }

    /// This engine's per-box scope (certificate store + NTP
    /// clock). Hosts/tests may read the offset/store state;
    /// consumers inside the engine resolve it through the
    /// task-local installed by `scoped`.
    pub fn scope(&self) -> runtime::EngineScope {
        self.scope.clone()
    }

    /// Run `future` with this engine's scope current.
    /// Every engine entry point that can dial, verify a
    /// certificate, or read the corrected clock goes
    /// through here (or is spawned from scoped work via
    /// `runtime::spawn_scoped`), so consumers always see
    /// this engine's store/offset — never another engine's.
    /// Engine task lifecycle (TaskTracker + CancellationToken
    /// in the engine scope): every spawn_scoped task of this
    /// engine — inbound listeners, connections, UDP workers,
    /// background services — is registered. Stop order: close
    /// entrances/services first (close_providers/close_ntp/
    /// close_endpoints/TUN shutdown), then close_tasks +
    /// bounded wait_tasks, then runtime shutdown.
    pub fn close_tasks(&self) {
        self.scope.close_tasks();
    }

    pub async fn wait_tasks(&self, timeout: std::time::Duration) -> bool {
        self.scope.wait_tasks(timeout).await
    }

    pub fn task_count(&self) -> usize {
        self.scope.task_count()
    }

    pub fn cancellation_token(&self) -> runtime::CancellationToken {
        self.scope.cancellation_token()
    }

    pub(crate) async fn scoped<T>(
        &self,
        future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> T {
        runtime::with_engine_scope(self.scope.clone(), future).await
    }

    /// Boxed-future form of `scoped` for the DialContext
    /// trait boundary: proto/endpoint callers may run on
    /// tasks that lost the scope (foreign spawns), so every
    /// callback into the engine re-installs it.
    pub(crate) fn scoped_box<'a, T: 'a>(
        &self,
        future: impl std::future::Future<Output = T> + Send + 'a,
    ) -> adapter::BoxFuture<'a, T> {
        let scope = self.scope.clone();
        Box::pin(runtime::with_engine_scope(scope, Box::pin(future)))
    }

    /// Install the host LocalDNSTransport (libbox
    /// PlatformInterface.LocalDNSTransport).
    pub fn set_local_dns_transport(&self, transport: Option<common::LocalDnsTransport>) {
        *self.dns.local_dns_transport.lock().unwrap() = transport;
    }

    pub fn set_require_local_dns_transport(&self, require: bool) {
        self.dns
            .require_local_dns_transport
            .store(require, Ordering::Relaxed);
    }

    pub fn has_local_dns_transport(&self) -> bool {
        self.dns.local_dns_transport.lock().unwrap().is_some()
    }

    /// experimental/clashmode/mode_list.go CalculateModeList +
    /// manager.go NewManager: default mode is clash_api
    /// default_mode or "Rule", prepended to the mode list when
    /// absent; other modes come from rule clash_mode conditions.
    pub(crate) fn initial_clash_mode(options: &Options) -> (String, Vec<String>) {
        fn collect(rule: &option::Rule, out: &mut Vec<String>) {
            match rule {
                option::Rule::Default { conditions, .. } => {
                    for mode in &conditions.clash_mode {
                        if !mode.is_empty() {
                            out.push(mode.clone());
                        }
                    }
                }
                option::Rule::Logical { rules, .. } => {
                    for rule in rules {
                        collect(rule, out);
                    }
                }
            }
        }
        fn collect_dns(rule: &option::DnsRule, out: &mut Vec<String>) {
            match rule {
                option::DnsRule::Default { conditions, .. } => {
                    for mode in &conditions.clash_mode {
                        if !mode.is_empty() {
                            out.push(mode.clone());
                        }
                    }
                }
                option::DnsRule::Logical { rules, .. } => {
                    for rule in rules {
                        collect_dns(rule, out);
                    }
                }
            }
        }
        // clashmode/mode_list.go CalculateModeList: route
        // rules then DNS rules, exact-string dedupe, custom
        // modes sorted, predefined Rule/Global/Direct (when
        // present) last in that order.
        let mut clash_modes: Vec<String> = Vec::new();
        for rule in &options.route.rules {
            collect(rule, &mut clash_modes);
        }
        for rule in &options.dns.rules {
            collect_dns(rule, &mut clash_modes);
        }
        let mut uniq: Vec<String> = Vec::new();
        for mode in clash_modes {
            if !uniq.contains(&mode) {
                uniq.push(mode);
            }
        }
        const PREDEFINED: [&str; 3] = ["Rule", "Global", "Direct"];
        let mut mode_list: Vec<String> = uniq
            .iter()
            .filter(|mode| !PREDEFINED.contains(&mode.as_str()))
            .cloned()
            .collect();
        mode_list.sort();
        for mode in PREDEFINED {
            if uniq.iter().any(|m| m == mode) {
                mode_list.push(mode.to_string());
            }
        }
        // clashmode/manager.go NewManager.
        let default_mode = options
            .experimental
            .clash_api
            .as_ref()
            .and_then(|api| api.default_mode.clone())
            .filter(|mode| !mode.is_empty())
            .unwrap_or_else(|| "Rule".to_string());
        if !mode_list.contains(&default_mode) {
            mode_list.insert(0, default_mode.clone());
        }
        (default_mode, mode_list)
    }

    /// Mark a host platform interface (libbox): clash API
    /// /restart is not mounted for platform hosts.
    pub fn set_platform_host(&self, present: bool) {
        self.platform_host.store(present, Ordering::Relaxed);
    }

    pub fn select(&self, group: &str, member: &str) -> Result<(), CoreError> {
        match self.kind_clone(group) {
            Some(OutboundKind::Selector {
                default,
                interrupt_exist_connections,
                ..
            }) => {
                let members = self.group_members(group);
                if !members.iter().any(|m| m == member) {
                    return Err(msg(format!("{member} is not a member of {group}")));
                }
                // selector.go SelectOutbound: swapping to the same
                // member returns without interrupting; a real
                // change interrupts existing connections (external
                // only with interrupt_exist_connections).
                let previous = self
                    .group
                    .selections
                    .lock()
                    .unwrap()
                    .get(group)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .or_else(|| members.first().cloned());
                self.group
                    .selections
                    .lock()
                    .unwrap()
                    .insert(group.to_string(), member.to_string());
                if previous.as_deref() != Some(member) {
                    self.interrupt_group_connections(group, interrupt_exist_connections);
                }
                // protocol/group/selector.go SelectOutbound stores
                // to cache_file when present.
                if let Some(cache) = self.cache_file() {
                    cache.store_selected(group, member);
                }
                self.log_tagged(
                    common::LogLevel::Info,
                    &common::instance_log_tag("outbound", "selector", group),
                    format!("selector {group} selected {member}"),
                );
                self.fire_select_hook(group, member);
                // Reference manager: selection change may
                // unreference an on-demand endpoint
                // (route/reference.go history/mode hooks).
                self.update_references();
                Ok(())
            }
            Some(_) => Err(msg(format!("{group} is not a selector"))),
            None => Err(msg(format!("unknown outbound: {group}"))),
        }
    }

    /// Inject host environment values (clash mode, network type,
    /// wifi, process/package/user) used by route/DNS conditions
    /// when a connection does not carry them.
    pub fn set_host_environment(&self, env: common::HostEnvironment) {
        *self.route.host_environment.lock().unwrap() = env;
    }

    /// route/router.go findProcessLevel / NeedFindProcess.
    pub(crate) fn find_process_level(&self) -> u8 {
        self.route.static_find_process_level.max(
            self.route
                .rule_set_find_process_level
                .load(Ordering::Relaxed),
        )
    }

    /// route/router.go updateRuleSetFindProcessLevel: recompute
    /// from loaded rule-set metadata after a set loads/updates.
    pub(crate) fn update_rule_set_find_process_level(&self) {
        let level = {
            let state = self.route.rule_sets_state.lock().unwrap();
            state
                .values()
                .flat_map(|set| set.rules.iter())
                .map(headless_find_process_level)
                .max()
                .unwrap_or(0)
        };
        self.route
            .rule_set_find_process_level
            .store(level, Ordering::Relaxed);
    }

    pub(crate) fn with_host_environment(&self, target: &Target) -> Target {
        let mut target = target.clone();
        let env = self.route.host_environment.lock().unwrap().clone();
        target.meta.apply_host_environment(&env);
        // gateway_mac_address (route/rule/
        // rule_item_gateway_mac_address.go): the network
        // manager's gateway MACs — default-interface
        // gateways' neighbor hardware addresses. Host-pushed
        // values win; otherwise Linux reads /proc/net/route
        // + /proc/net/arp (dns::cache helpers). Platforms
        // without a neighbor source leave it empty, which
        // never matches (official stub behavior). IPv6
        // gateways are not resolved yet (recorded gap).
        if self.route.needs_gateway_mac && target.meta.gateway_mac_addresses.is_empty() {
            target.meta.gateway_mac_addresses = dns::gateway_macs(&dns::system_gateways());
        }
        // route/rule/rule_item_clash_mode.go reads the clash mode
        // manager; it exists when clash_api is configured.
        if target.meta.clash_mode.is_none() && self.options.experimental.clash_api.is_some() {
            target.meta.clash_mode = Some(self.clash_mode());
        }
        // route.find_neighbor / dhcp_lease_files: fill source
        // MAC/hostname from the neighbor table and DHCP leases
        // (route/neighbor*.go upstream; here /proc/net/arp +
        // dnsmasq/ISC lease files).
        if (self.options.route.find_neighbor || !self.options.route.dhcp_lease_files.is_empty())
            && (target.meta.source_mac_address.is_none() || target.meta.source_hostname.is_none())
        {
            if let Some(source_ip) = target.meta.source_ip {
                let (mac, hostname) =
                    neighbor_lookup(source_ip, &self.options.route.dhcp_lease_files);
                if target.meta.source_mac_address.is_none() {
                    target.meta.source_mac_address = mac;
                }
                if target.meta.source_hostname.is_none() {
                    target.meta.source_hostname = hostname;
                }
            }
        }
        // PlatformInterface.FindConnectionOwner: fill process /
        // package / user when the inbound did not carry them
        // (route/rule/rule_item_process*.go, rule_item_package_name.go).
        // Only when a process condition (or find_process) needs
        // it (route/router.go NeedFindProcess; previously the
        // host callback ran unconditionally), only for local
        // sources when interface addresses are known
        // (process_cache.go isLocalSource), cached 200ms/256
        // entries per flow tuple (processCache).
        let find_level = self.find_process_level();
        if find_level > 0
            && target.meta.process_path.is_none()
            && target.meta.package_name.is_none()
        {
            if let (Some(src_ip), Some(src_port)) = (target.meta.source_ip, target.meta.source_port)
            {
                let known_addrs: Vec<IpAddr> = target
                    .meta
                    .interface_addresses
                    .iter()
                    .copied()
                    .chain(
                        target
                            .meta
                            .host_interfaces
                            .iter()
                            .flat_map(|(_, _, addrs)| addrs.iter().copied()),
                    )
                    .collect();
                let local_source =
                    src_ip.is_loopback() || known_addrs.is_empty() || known_addrs.contains(&src_ip);
                if local_source {
                    let key = (
                        target.network.clone(),
                        src_ip.to_string(),
                        src_port,
                        target.host.clone(),
                        target.port,
                        find_level,
                    );
                    let cached = self
                        .platform
                        .owner_cache
                        .lock()
                        .unwrap()
                        .get(&key)
                        .filter(|(at, _)| at.elapsed() <= std::time::Duration::from_millis(200))
                        .map(|(_, owner)| owner.clone());
                    let owner = match cached {
                        Some(owner) => owner,
                        None => {
                            let finder = self.platform.owner_finder.lock().unwrap().clone();
                            let owner = finder.and_then(|finder| {
                                finder(
                                    if target.network == "udp" { 17 } else { 6 },
                                    &src_ip.to_string(),
                                    i32::from(src_port),
                                    &target.host,
                                    i32::from(target.port),
                                )
                            });
                            let mut cache = self.platform.owner_cache.lock().unwrap();
                            cache.retain(|_, (at, _)| {
                                at.elapsed() <= std::time::Duration::from_millis(200)
                            });
                            if cache.len() >= 256 {
                                cache.clear();
                            }
                            cache.insert(key, (std::time::Instant::now(), owner.clone()));
                            owner
                        }
                    };
                    if let Some(owner) = owner {
                        if target.meta.process_name.is_none() {
                            target.meta.process_name = owner.process_name();
                        }
                        if !owner.process_path.is_empty() {
                            target.meta.process_path = Some(owner.process_path.clone());
                        }
                        if target.meta.package_name.is_none() {
                            target.meta.package_name = owner.package_names.first().cloned();
                        }
                        if target.meta.user.is_none() && !owner.user_name.is_empty() {
                            target.meta.user = Some(owner.user_name.clone());
                        }
                        if target.meta.user_id.is_none() && owner.user_id >= 0 {
                            target.meta.user_id = Some(owner.user_id);
                        }
                    }
                }
            }
        }
        target
    }

    pub(crate) fn load_inline_rule_sets(&self) {
        for set in &self.options.route.rule_sets {
            if let option::RuleSetKind::Inline { rules } = &set.kind {
                for tag in &set.tags {
                    if let Err(error) = self.install_rule_set(
                        tag,
                        ruleset::RuleSetState {
                            rules: rules.clone(),
                            loaded: true,
                            last_updated: Some(std::time::SystemTime::now()),
                            ..Default::default()
                        },
                    ) {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            "router",
                            format!("rule-set {tag} load failed: {error}"),
                        );
                    }
                }
            }
        }
        self.update_rule_set_find_process_level();
    }

    /// common/interrupt.Group.Interrupt(flag): internal
    /// connections always close; external only when flag is set.
    pub(crate) fn interrupt_group_connections(&self, group: &str, interrupt_external: bool) {
        let mut handles = Vec::new();
        {
            let mut all = self.group.group_connections.lock().unwrap();
            if let Some(connections) = all.get_mut(group) {
                connections.retain(|conn| match conn.handle.upgrade() {
                    None => false,
                    Some(handle) => {
                        if !conn.external || interrupt_external {
                            handles.push(handle);
                            false
                        } else {
                            true
                        }
                    }
                });
            }
        }
        for handle in handles {
            handle.interrupt();
        }
    }

    pub(crate) fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>> {
        if groups.is_empty() {
            return None;
        }
        let handle = InterruptHandle::new();
        let mut all = self.group.group_connections.lock().unwrap();
        for group in groups {
            let connections = all.entry(group.clone()).or_default();
            connections.retain(|conn| conn.handle.strong_count() > 0);
            connections.push(GroupConnection {
                handle: Arc::downgrade(&handle),
                external,
            });
        }
        Some(handle)
    }

    pub(crate) fn wrap_group_stream(
        &self,
        stream: BoxStream,
        groups: &[String],
        external: bool,
    ) -> BoxStream {
        match self.register_group_connection(groups, external) {
            Some(handle) => Box::pin(InterruptStream {
                inner: stream,
                handle,
            }),
            None => stream,
        }
    }

    pub(crate) fn wrap_group_packet(
        &self,
        conn: PacketConn,
        groups: &[String],
        external: bool,
    ) -> PacketConn {
        match self.register_group_connection(groups, external) {
            Some(handle) => Arc::new(InterruptPacket {
                inner: conn,
                handle,
            }),
            None => conn,
        }
    }

    pub(crate) fn resolve_group(&self, tag: &str, depth: usize) -> Result<String, CoreError> {
        self.resolve_group_network(tag, depth, "tcp")
    }

    pub(crate) fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        self.resolve_group_network_key(tag, depth, network, None)
    }

    /// `key` = (source, destination host) for loadbalance
    /// consistent-hashing/sticky-sessions (getKey /
    /// getKeyWithSrcAndDst in protocol/group/loadbalance.go).
    pub(crate) fn resolve_group_network_key(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
        key: Option<&(String, String)>,
    ) -> Result<String, CoreError> {
        if depth > 16 {
            return Err(msg("outbound group nesting too deep (cycle?)"));
        }
        if self.is_endpoint(tag) {
            return Ok(tag.to_string());
        }
        let kind = self
            .kind_clone(tag)
            .ok_or_else(|| msg(format!("unknown outbound: {tag}")))?;
        match &kind {
            OutboundKind::Selector { default, .. } => {
                record_group_chain(tag);
                // selector.go outboundSelect: explicit selection, then
                // default, then first member (Compatible if empty).
                let members = self.group_members(tag);
                let picked = self
                    .group
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|m| members.contains(m))
                    .or_else(|| default.clone().filter(|d| members.contains(d)))
                    .unwrap_or_else(|| members[0].clone());
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            OutboundKind::UrlTest { .. } => {
                record_group_chain(tag);
                let members = self.group_members(tag);
                let picked = self.urltest_pick_network(tag, &members, network);
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            OutboundKind::LoadBalance { .. } => {
                let members = self.group_members(tag);
                let picked = self.loadbalance_pick(tag, &members, network, key);
                self.resolve_group_network_key(&picked, depth + 1, network, key)
            }
            _ => Ok(tag.to_string()),
        }
    }

    pub(crate) fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return Some(outbound.kind.clone());
        }
        if let Some(outbound) = self.group.dynamic.lock().unwrap().get(tag) {
            return Some(outbound.kind.clone());
        }
        if tag == "Compatible" && !self.options.providers.is_empty() {
            return Some(OutboundKind::Direct {
                detour: None,
                domain_resolver: None,
                proxy_protocol: 0,
            });
        }
        // Implicit direct fallback (adapter/outbound/manager.go
        // Initialize + box.go): created only when there are no
        // outbounds at all; endpoints do not count.
        if tag == "direct"
            && self.options.outbounds.is_empty()
            && !self.options.endpoints.iter().any(|e| e.tag == "direct")
        {
            return Some(OutboundKind::Direct {
                detour: None,
                domain_resolver: None,
                proxy_protocol: 0,
            });
        }
        None
    }

    /// route/rule/rule_abstract.go Disabled().
    pub(crate) fn rule_disabled(&self, index: usize) -> bool {
        self.route
            .rule_disabled
            .get(index)
            .is_some_and(|disabled| disabled.load(Ordering::Relaxed))
    }

    /// abstractRule.ChangeStatus(): toggle by UUID, false when
    /// the UUID is not a route rule (clash API 404).
    pub(crate) fn toggle_rule_status(&self, uuid: &str) -> bool {
        // findRuleByUUID searches route rules, then DNS rules.
        if let Some(index) = self.route.rule_uuids.iter().position(|known| known == uuid) {
            self.route.rule_disabled[index].fetch_xor(true, Ordering::Relaxed);
            self.update_references();
            return true;
        }
        if let Some(index) = self
            .dns
            .dns_rule_uuids
            .iter()
            .position(|known| known == uuid)
        {
            self.dns.dns_rule_disabled[index].fetch_xor(true, Ordering::Relaxed);
            self.update_references();
            return true;
        }
        false
    }

    /// DNS rule Disabled() (dns/router.go walkDNSRules skips).
    pub(crate) fn dns_rule_disabled(&self, index: usize) -> bool {
        self.dns.dns_rule_disabled(index)
    }

    /// AbstractDialerOptions for a leaf tag, with route
    /// default_network_* filling unset network selection
    /// (common/dialer/default.go DefaultOptions).
    pub(crate) fn dialer_for(&self, tag: &str) -> common::DialerOptions {
        let mut dialer =
            if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
                outbound.dialer.clone()
            } else if let Some(outbound) = self.group.dynamic.lock().unwrap().get(tag) {
                outbound.dialer.clone()
            } else if let Some(endpoint) = self.endpoint_clone(tag) {
                endpoint.dialer.clone()
            } else {
                common::DialerOptions::default()
            };
        // `netns` references resolve at socket creation through
        // the manager's ResolvePath table (platform::resolve_netns);
        // nothing to pre-resolve here.
        let route = &self.options.route;
        if dialer.network_strategy.is_none() {
            dialer.network_strategy = route.default_network_strategy.clone();
        }
        if dialer.network_type.is_empty() {
            dialer.network_type = route.default_network_type.clone();
        }
        if dialer.fallback_network_type.is_empty() {
            dialer.fallback_network_type = route.default_fallback_network_type.clone();
        }
        if dialer.fallback_delay.is_none() {
            dialer.fallback_delay = route.default_fallback_delay;
        }
        // Route-action network_strategy/fallback_delay
        // (metadata) wins over outbound and route defaults.
        let route_override = net::current_route_dialer_override();
        if route_override.network_strategy.is_some() {
            dialer.network_strategy = route_override.network_strategy;
        }
        if route_override.fallback_delay.is_some() {
            dialer.fallback_delay = route_override.fallback_delay;
        }
        dialer
    }

    /// DialerOptions.network restriction for a leaf tag (empty =
    /// unrestricted).
    pub(crate) fn outbound_network(&self, tag: &str) -> Vec<String> {
        if let Some(outbound) = self.options.outbounds.iter().find(|o| o.tag == tag) {
            return outbound.network.clone();
        }
        if let Some(outbound) = self.group.dynamic.lock().unwrap().get(tag) {
            return outbound.network.clone();
        }
        Vec::new()
    }

    /// Whether a group member supports a network (urltest
    /// Select(network) member filter; adapter Network lists).
    pub(crate) fn member_supports_network(&self, tag: &str, network: &str) -> bool {
        if self.endpoint_options(tag).is_some() {
            // protocol/wireguard/endpoint.go: tcp/udp/icmp adapter
            // (icmp dialing itself is not exposed by the engine).
            return matches!(network, "tcp" | "udp" | "icmp");
        }
        if self.is_endpoint(tag) {
            // VPN endpoints serve tcp/udp through the inner stack.
            return matches!(network, "tcp" | "udp");
        }
        let restriction = self.outbound_network(tag);
        if !restriction.is_empty() {
            return restriction.iter().any(|n| n == network);
        }
        match self.kind_clone(tag) {
            // protocol/shadowtls/outbound.go and
            // protocol/ssh/outbound.go: TCP only upstream.
            Some(OutboundKind::ShadowTls { .. }) | Some(OutboundKind::Ssh { .. }) => {
                network == "tcp"
            }
            // protocol/naive/outbound.go: UDP only with UoT.
            Some(OutboundKind::Naive {
                udp_over_tcp_enabled,
                ..
            }) => network == "tcp" || udp_over_tcp_enabled,
            // SBR protocol/snell/outbound.go: UDP requires v3+.
            Some(OutboundKind::Snell { version, .. }) => network == "tcp" || version >= 3,
            // protocol/tor/outbound.go: ListenPacket os.ErrInvalid.
            Some(OutboundKind::Tor { .. }) => network == "tcp",
            // protocol/bridge/outbound.go: Network() lists
            // tcp/udp but Dial/ListenPacket error (L3 only).
            Some(OutboundKind::Bridge { .. }) => true,
            Some(_) => true,
            None => false,
        }
    }

    pub(crate) fn check_network(&self, tag: &str, network: &str) -> Result<(), CoreError> {
        if self.member_supports_network(tag, network) {
            Ok(())
        } else {
            Err(msg(format!(
                "outbound {tag} does not support network {network}"
            )))
        }
    }
}
