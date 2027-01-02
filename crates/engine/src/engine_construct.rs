// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Immutable input to box construction. Share only within one accepted
/// configuration. No path lookups, host state, or runtime objects here.
#[derive(Clone)]
pub struct PreparedOptions {
    options: Arc<Options>,
    static_outbound_order: Arc<[usize]>,
}

impl PreparedOptions {
    const STATIC_OUTBOUND_INDEX_MIN: usize = 128;

    pub fn new(mut options: Options) -> Self {
        // Phase 2b: resolve certificate_provider/acme
        // definitions to registry keys and inject into the
        // common TLS fields; tls reads only the injected key.
        for tls in options.all_inbound_tls_mut() {
            if let Some(reference) = &tls.certificate_provider {
                tls.inner.certificate_provider_key = Some(match reference {
                    option::CertificateProviderRef::Tag(tag) => tag.clone(),
                    option::CertificateProviderRef::Inline(provider) => {
                        service::cert_provider::inline_key(provider)
                    }
                });
            }
            if let Some(provider) = &tls.acme {
                tls.inner.acme_provider_key = Some(service::cert_provider::inline_key(provider));
            }
        }
        // Only index large, immutable snapshots. Stable ordering plus a lower
        // bound retains the original first match, even before validation.
        let static_outbound_order = if options.outbounds.len() >= Self::STATIC_OUTBOUND_INDEX_MIN {
            let mut order: Vec<_> = (0..options.outbounds.len()).collect();
            order.sort_by(|&a, &b| options.outbounds[a].tag.cmp(&options.outbounds[b].tag));
            Arc::from(order)
        } else {
            Arc::default()
        };
        Self {
            options: Arc::new(options),
            static_outbound_order,
        }
    }

    pub fn options(&self) -> &Options {
        &self.options
    }
}

impl Engine {
    pub fn new(options: Options) -> Arc<Self> {
        Self::from_prepared(PreparedOptions::new(options))
    }

    /// Always construct fresh managers, hooks, logger, certificate store
    /// and engine scope, including after a pre-start preview or a reload.
    pub fn from_prepared(prepared: PreparedOptions) -> Arc<Self> {
        adapter::register_config_parser(|input| option::parse(input).map_err(|e| e.to_string()));
        let PreparedOptions {
            options,
            static_outbound_order,
        } = prepared;
        // Phase 3d: group domain assembled here, host
        // contract injected below once the engine Arc
        // exists.
        let group_manager = group::GroupManager::new(
            &options.outbounds,
            options.experimental.urltest_unified_delay,
        );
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
            .map(|_| route::new_rule_uuid())
            .collect();
        let rule_disabled: Vec<std::sync::atomic::AtomicBool> = (0..options.route.rules.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let dns_rule_uuids: Vec<String> = (0..options.dns.rules.len())
            .map(|_| route::new_rule_uuid())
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
                .map(route::rule_find_process_level)
                .chain(
                    options
                        .dns
                        .rules
                        .iter()
                        .map(route::dns_rule_find_process_level),
                )
                .max()
                .unwrap_or(0)
        };
        let needs_gateway_mac = options
            .route
            .rules
            .iter()
            .any(route::rule_needs_gateway_mac)
            || options
                .dns
                .rules
                .iter()
                .any(route::dns_rule_needs_gateway_mac);
        // box.New: netns manager construction validates declared
        // namespaces and publishes the ResolvePath table.
        let netns_error =
            platform::netns::construct_network_namespaces(&options.network_namespaces);
        // box.New: certificate store construction (eager load
        // for non-system/custom/Android) and registration in
        // the box context, so pre-start dials (tools
        // createPreStartedClient) already verify against this
        // engine's store. A construction error is deferred to
        // start_services (new is infallible, like logger_error).
        let scope = runtime::EngineScope::with_logger(Some(logger.clone()));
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
            options.clone(),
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
        // Phase 3e: route domain assembled here, injected
        // below once the engine Arc exists.
        let route_manager = route::RouteManager::new(
            options.clone(),
            rule_uuids,
            rule_disabled,
            static_find_process_level,
            needs_gateway_mac,
        );
        // Phase 3f: tunnel domain assembled here, injected
        // below once the engine Arc exists.
        let tunnel_manager = tunnel::TunnelManager::new(options.clone());
        // Phase 3g-1: service domain assembled here,
        // injected below once the engine Arc exists.
        let service_manager = service::ServiceManager::new(
            options.clone(),
            logger.clone(),
            scope.clone(),
            clash_mode,
            mode_list,
            service::service_runtime::unix_now(),
        );
        let engine = Arc::new(Self {
            static_outbound_order,
            dns: dns_router,
            group: group_manager,
            dynamic_nodes: DynamicNodeRegistryState::new(),
            route: route_manager,
            tunnel: tunnel_manager,
            trim_gate: Mutex::new(common::TrimGate::default()),
            dial_gate: Default::default(),
            proto_cache: ProtoCacheState {
                interface_history: Mutex::new(HashMap::new()),
                inbound_replay: Default::default(),
                anytls_clients: Mutex::new(HashMap::new()),
                mux_clients: Mutex::new(HashMap::new()),
                v2ray_pools: Mutex::new(HashMap::new()),
                vless_encryption: Mutex::new(HashMap::new()),
                vless_decryption: Mutex::new(HashMap::new()),
                ssh_clients: Mutex::new(HashMap::new()),
                snell_clients: Mutex::new(HashMap::new()),
                tor_clients: tokio::sync::Mutex::new(HashMap::new()),
                naive_clients: Mutex::new(HashMap::new()),
                quic_clients: Mutex::new(HashMap::new()),
                wg_clients: tokio::sync::Mutex::new(HashMap::new()),
                tailscale_nodes: Mutex::new(HashMap::new()),
                wg_nodes: Mutex::new(HashMap::new()),
                tailcat_clients: Mutex::new(HashMap::new()),
                tailcat_servers: Mutex::new(HashMap::new()),
            },
            http_client: http_client::HttpClientState::new(),
            service: service_manager,
            platform: PlatformState {
                netns_error: Mutex::new(netns_error),
                netns_holder_args: Mutex::new(Vec::new()),
                netns_holders: Mutex::new(Vec::new()),
                netns_started: Mutex::new(false),
                system_proxies: Mutex::new(Vec::new()),
                owner_finder: Mutex::new(None),
                owner_generation: std::sync::atomic::AtomicU64::new(0),
                owner_cache: Mutex::new(HashMap::new()),
            },
            weak: Mutex::new(std::sync::Weak::new()),
            options,
            scope,
            startup_claimed: AtomicBool::new(false),
            cert_store_error: Mutex::new(cert_store_error),
            logger,
            logger_error: Mutex::new(logger_error),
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
        // Install the group host contract before inline
        // providers load (adapter::GroupContext +
        // group::GroupHost registry/factory; weak, the
        // engine owns the manager).
        {
            let host: Arc<dyn group::GroupHost> = engine.clone();
            engine.group.set_host(Arc::downgrade(&host));
        }
        // Install the route host contract before inline
        // providers/rule-sets load (adapter::RouteContext
        // + route::RouteHost; weak, the engine owns the
        // manager).
        {
            let host: Arc<dyn route::RouteHost> = engine.clone();
            engine.route.set_host(Arc::downgrade(&host));
        }
        // Install the tunnel host contract before inline
        // providers load (adapter::TunnelContext +
        // tunnel::TunnelHost factory; weak, the engine
        // owns the manager).
        {
            let host: Arc<dyn tunnel::TunnelHost> = engine.clone();
            engine.tunnel.set_host(Arc::downgrade(&host));
        }
        // Install the service host contract before
        // inline providers load (service::ServiceHost;
        // weak, the engine owns the manager).
        {
            let host: Arc<dyn service::ServiceHost> = engine.clone();
            engine.service.set_host(Arc::downgrade(&host));
        }
        // Inline providers hold their nodes from construction
        // (provider/local/lcoal.go NewProviderInline UpdateNodes).
        engine.load_inline_providers();
        engine.route.load_inline_rule_sets();
        engine
    }

    /// box.New constructs every declared outbound before any dial, even
    /// when a selector will never pick it. Keep DNS-only ECH lazy.
    pub(crate) fn outbound_ech_problems(&self) -> Vec<String> {
        use OutboundKind::*;
        let mut problems = Vec::new();
        for (index, outbound) in self.options.outbounds.iter().enumerate() {
            let tls = match &outbound.kind {
                Http { tls, .. }
                | Vless { tls, .. }
                | Vmess { tls, .. }
                | Trojan { tls, .. }
                | AnyTls { tls, .. }
                | ShadowTls { tls, .. }
                | Hysteria { tls, .. }
                | Hysteria2 { tls, .. }
                | Tuic { tls, .. }
                | Naive { tls, .. } => tls,
                _ => continue,
            };
            let Some(tls) = tls else { continue };
            let naive = matches!(outbound.kind, Naive { .. });
            if let Err(error) = tls::ech_query::validate_static_ech(tls, naive) {
                problems.push(format!(
                    "initialize outbound[{index}] {}[{}]: {error}",
                    outbound.type_name(),
                    outbound.tag
                ));
            }
        }
        problems
    }

    /// adapter/outbound/manager.go Initialize/sortOutbounds: all declared
    /// dependencies participate, including unused groups and unpicked members.
    /// Only validate here; dynamic selections are checked on the active dial path.
    pub(crate) fn outbound_dependency_error(&self) -> Option<String> {
        let options = &self.options;
        let mut nodes = Vec::with_capacity(options.outbounds.len() + options.endpoints.len());
        for (index, outbound) in options.outbounds.iter().enumerate() {
            // protocol/direct/outbound.go NewOutbound runs before dependency
            // sorting. A self-reference is a direct error, not a cycle.
            if matches!(outbound.kind, OutboundKind::Direct { .. })
                && outbound.kind.detour().is_some()
            {
                return Some(format!(
                    "initialize outbound[{index}]: `detour` is not supported in direct context"
                ));
            }
            let members: &[String] = match &outbound.kind {
                OutboundKind::Selector { outbounds, .. }
                | OutboundKind::UrlTest { outbounds, .. }
                | OutboundKind::LoadBalance { outbounds, .. } => outbounds,
                _ => &[],
            };
            nodes.push((outbound.tag.as_str(), members, outbound.kind.detour()));
        }
        for endpoint in &options.endpoints {
            // transport/device/peer.go: a derived adapter depends on its
            // base. The Tailscale base itself declares no dependencies
            // (protocol/tailscale/endpoint.go), even if its dialer has one.
            let dependency = match &endpoint.derived {
                Some(derived) => Some(derived.base()),
                None if matches!(endpoint.kind, option::EndpointKind::Tailscale(_)) => None,
                None => endpoint.detour().filter(|tag| !tag.is_empty()),
            };
            nodes.push((endpoint.tag.as_str(), &[], dependency));
        }

        // Ordered iterative DFS yields the first blocked root and the first
        // blocked member at each step, as in sortOutbounds' diagnostic.
        // Each static tag leaves pending once. An edge to a finished tag
        // or a dynamic provider member is not a back edge.
        let mut pending: HashMap<_, _> = nodes
            .iter()
            .map(|&(tag, members, detour)| (tag, members.iter().map(String::as_str).chain(detour)))
            .collect();
        let mut active = std::collections::HashSet::new();
        let mut stack = Vec::new();
        for (root, ..) in nodes {
            let Some(deps) = pending.remove(root) else {
                continue;
            };
            active.insert(root);
            stack.push((root, deps));
            while let Some((tag, deps)) = stack.last_mut() {
                let Some(next) = deps.next() else {
                    active.remove(*tag);
                    stack.pop();
                    continue;
                };
                if active.contains(next) {
                    let mut path: Vec<_> = stack.iter().map(|(tag, _)| *tag).collect();
                    path.push(next);
                    return Some(format!(
                        "circular outbound dependency: {}",
                        path.join(" -> ")
                    ));
                }
                if let Some(children) = pending.remove(next) {
                    active.insert(next);
                    stack.push((next, children));
                }
            }
        }
        None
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
        // Service tasks (clash_api listener included) die
        // with this generation; clear the started latch and
        // advertised clash_api address so a same-engine
        // restart re-runs start_services and rebinds.
        // Callers that wait for the old ports to free
        // capture the addresses before close_tasks.
        self.service.reset_services_for_restart();
        self.scope.close_tasks();
        self.group.set_network_paused(false);
        self.startup_claimed
            .store(false, std::sync::atomic::Ordering::Release);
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

    /// Inject host environment values (clash mode, network type,
    /// wifi, process/package/user) used by route/DNS conditions
    /// when a connection does not carry them.
    pub fn set_host_environment(&self, mut env: common::HostEnvironment) {
        // Rule matching compares network_type exactly
        // against wifi/cellular/ethernet/other; host
        // vocabulary (Wi-Fi, mobile, ...) must canonicalize
        // here too, not only at the ffi entrances.
        env.normalize_network_types();
        self.route.set_host_environment(env);
    }

    /// route/router.go findProcessLevel / NeedFindProcess.
    pub(crate) fn find_process_level(&self) -> u8 {
        self.route.find_process_level()
    }

    pub(crate) fn with_host_environment(&self, target: &Target) -> Target {
        let mut target = target.clone();
        let env = self.route.host_environment();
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
        if self.route.needs_gateway_mac() && target.meta.gateway_mac_addresses.is_empty() {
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
                let (mac, hostname) = platform::neighbor::neighbor_lookup(
                    source_ip,
                    &self.options.route.dhcp_lease_files,
                );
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
                // Platform owner callbacks identify an existing socket. A
                // hostname would make Android's InetSocketAddress(String, int)
                // do a blocking system lookup on the engine worker. Keep all
                // inherited metadata, but skip owner lookup for synthetic tuples.
                let destination = target.host.parse::<IpAddr>().ok();
                if (self.platform_host.load(Ordering::Relaxed)
                    || target.meta.preferred_by_dns_context)
                    && (src_port == 0
                        || target.port == 0
                        || !matches!(target.network.as_str(), "tcp" | "udp")
                        || destination.is_none())
                {
                    return target;
                }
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
                // libbox MyInterfaceAddress also includes the application's
                // own TUN addresses. A subnet neighbour is not a local socket.
                let local_source = src_ip.is_loopback()
                    || known_addrs.is_empty()
                    || known_addrs.contains(&src_ip)
                    || self
                        .options
                        .inbounds
                        .iter()
                        .any(|inbound| match &inbound.kind {
                            option::InboundKind::Tun(t) => t.address.iter().any(|p| {
                                p.split_once('/')
                                    .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                                    == Some(src_ip)
                            }),
                            _ => false,
                        });
                if local_source {
                    // AddrPort keys canonicalize numeric spellings. A non-platform
                    // searcher can query by source alone for a domain destination.
                    // Never give a name to a socket callback that might resolve it.
                    let owner_host = destination.map(|ip| ip.to_string()).unwrap_or_default();
                    let owner_port = if destination.is_some() {
                        target.port
                    } else {
                        0
                    };
                    let key = (
                        target.network.clone(),
                        src_ip.to_string(),
                        src_port,
                        owner_host.clone(),
                        owner_port,
                        find_level,
                    );
                    let generation = self.platform.owner_generation.load(Ordering::Acquire);
                    let cached = self
                        .platform
                        .owner_cache
                        .lock()
                        .unwrap()
                        .get_mut(&key)
                        .filter(|entry| {
                            entry.result.0.elapsed() <= std::time::Duration::from_millis(200)
                        })
                        .map(|entry| {
                            entry.last_used = std::time::Instant::now();
                            entry.result.1.clone()
                        });
                    let owner = match cached {
                        Some(owner) => owner,
                        None => {
                            let finder = self.platform.owner_finder.lock().unwrap().clone();
                            let owner = finder.and_then(|finder| {
                                finder(
                                    if target.network == "udp" { 17 } else { 6 },
                                    &src_ip.to_string(),
                                    i32::from(src_port),
                                    &owner_host,
                                    i32::from(owner_port),
                                )
                            });
                            let mut cache = self.platform.owner_cache.lock().unwrap();
                            // Check under the cache lock so a reset racing the
                            // host callback cannot repopulate a newer network.
                            if self.platform.owner_generation.load(Ordering::Acquire) == generation
                            {
                                cache.retain(|_, entry| {
                                    entry.result.0.elapsed()
                                        <= std::time::Duration::from_millis(200)
                                });
                                if cache.len() >= 256 && !cache.contains_key(&key) {
                                    if let Some(oldest) = cache
                                        .iter()
                                        .min_by_key(|(_, entry)| entry.last_used)
                                        .map(|(key, _)| key.clone())
                                    {
                                        cache.remove(&oldest);
                                    }
                                }
                                let now = std::time::Instant::now();
                                cache.insert(
                                    key,
                                    crate::engine_state::CachedOwner {
                                        result: (now, owner.clone()),
                                        last_used: now,
                                    },
                                );
                            }
                            owner
                        }
                    };
                    if self.platform.owner_generation.load(Ordering::Acquire) != generation {
                        return target;
                    }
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

    #[inline]
    fn static_outbound(&self, tag: &str) -> Option<&option::Outbound> {
        let nodes = &self.options.outbounds;
        if nodes.len() < PreparedOptions::STATIC_OUTBOUND_INDEX_MIN {
            return nodes.iter().find(|node| node.tag == tag);
        }
        self.indexed_outbound(tag)
    }

    #[inline(never)]
    fn indexed_outbound(&self, tag: &str) -> Option<&option::Outbound> {
        let nodes = &self.options.outbounds;
        let order = &self.static_outbound_order;
        // Keep the first (often default) outbound a constant-time hit.
        if nodes[0].tag == tag {
            return Some(&nodes[0]);
        }
        let pos = order.partition_point(|&i| nodes[i].tag.as_str() < tag);
        let node = &nodes[*order.get(pos)?];
        (node.tag == tag).then_some(node)
    }

    /// Outbound kind by tag (static, provider-dynamic,
    /// implicit Compatible/direct); exposed for the route
    /// implicit-direct regression test (Phase 3e).
    #[doc(hidden)]
    pub fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        if let Some(outbound) = self.static_outbound(tag) {
            return Some(outbound.kind.clone());
        }
        if let Some(outbound) = self.dynamic_nodes.outbounds.lock().unwrap().get(tag) {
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
        self.route.rule_disabled(index)
    }

    /// abstractRule.ChangeStatus(): toggle by UUID, false when
    /// the UUID is not a route rule (clash API 404).
    #[doc(hidden)]
    pub fn toggle_rule_status(&self, uuid: &str) -> bool {
        // findRuleByUUID searches route rules, then DNS rules.
        if self.route.toggle_rule_status(uuid) {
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
        let mut dialer = if let Some(outbound) = self.static_outbound(tag) {
            outbound.dialer.clone()
        } else if let Some(outbound) = self.dynamic_nodes.outbounds.lock().unwrap().get(tag) {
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
        // common/dialer/default.go inherits the three selectors as a set.
        if dialer.network_strategy.is_none()
            && dialer.network_type.is_empty()
            && dialer.fallback_network_type.is_empty()
        {
            dialer.network_strategy = route.default_network_strategy.clone();
            dialer.network_type = route.default_network_type.clone();
            dialer.fallback_network_type = route.default_fallback_network_type.clone();
        }
        if dialer.fallback_delay.is_none_or(|d| d.is_zero()) && !dialer.fallback_immediate {
            dialer.fallback_delay = route.default_fallback_delay;
        }
        // Route-action network_strategy/fallback_delay
        // (metadata) wins over outbound and route defaults.
        let route_override = net::current_route_dialer_override();
        if route_override.network_strategy.is_some() {
            dialer.network_strategy = route_override.network_strategy;
        }
        if route_override.fallback_delay.is_some_and(|d| !d.is_zero()) {
            dialer.fallback_immediate = false;
            dialer.fallback_delay = route_override.fallback_delay;
        }
        if dialer.network_strategy.is_some()
            || !dialer.network_type.is_empty()
            || !dialer.fallback_network_type.is_empty()
        {
            dialer.own_interfaces = self
                .options
                .inbounds
                .iter()
                .filter_map(|i| match &i.kind {
                    option::InboundKind::Tun(t) => t.interface_name.clone(),
                    _ => None,
                })
                .collect();
        }
        dialer
    }

    pub(super) fn interface_history(
        &self,
        tag: &str,
        opts: &common::DialerOptions,
    ) -> Option<Arc<net::socket::InterfaceHistory>> {
        if opts.network_strategy.is_none()
            && opts.network_type.is_empty()
            && opts.fallback_network_type.is_empty()
        {
            return None;
        }
        Some(
            self.proto_cache
                .interface_history
                .lock()
                .unwrap()
                .entry(tag.to_owned())
                .or_default()
                .clone(),
        )
    }

    /// DialerOptions.network restriction for a leaf tag (empty =
    /// unrestricted).
    pub(crate) fn outbound_network(&self, tag: &str) -> Vec<String> {
        if let Some(outbound) = self.static_outbound(tag) {
            return outbound.network.clone();
        }
        if let Some(outbound) = self.dynamic_nodes.outbounds.lock().unwrap().get(tag) {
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
