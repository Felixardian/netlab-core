// Phase 3d assembly:
// the group domain lives in crates/group; the engine is
// the composition root. It injects the configured
// outbounds at construction, then itself as the host
// contract — adapter::GroupContext (leaf dial/log/scope/
// member-network narrow contract) plus group::GroupHost
// (configuration-typed queries and the dynamic-node
// registry/factory build interface). Provider dynamic
// node bodies are built and stored here, in the
// engine-owned registry the dial path reads; the group
// crate never stores them. The wrappers keep the
// existing engine-internal and public call signatures
// unchanged; all selection/URLTest/provider semantics
// live in the crate.

#[allow(unused_imports)]
use super::*;
use std::collections::HashMap;

/// Engine-owned registry of provider-injected nodes by
/// full tag (`<provider>/<node>`), built through the
/// group domain's factory interface. The dial path
/// (kind_clone/dialer/endpoint lookup) reads it exactly
/// as it read the former GroupState dynamic maps.
pub(crate) struct DynamicNodeRegistryState {
    pub(crate) outbounds: Mutex<HashMap<String, option::Outbound>>,
    pub(crate) endpoints: Mutex<HashMap<String, option::Endpoint>>,
}

impl DynamicNodeRegistryState {
    pub(crate) fn new() -> Self {
        Self {
            outbounds: Mutex::new(HashMap::new()),
            endpoints: Mutex::new(HashMap::new()),
        }
    }
}

/// One provider update's registry session: both registry
/// locks held for the whole apply, as the former
/// dynamic-map locks were.
struct DynamicRegistrySession<'a> {
    engine: &'a Engine,
    outbounds: std::sync::MutexGuard<'a, HashMap<String, option::Outbound>>,
    endpoints: std::sync::MutexGuard<'a, HashMap<String, option::Endpoint>>,
}

impl group::DynamicNodeRegistry for DynamicRegistrySession<'_> {
    fn contains_outbound(&self, tag: &str) -> bool {
        self.outbounds.contains_key(tag)
    }
    fn contains_endpoint(&self, tag: &str) -> bool {
        self.endpoints.contains_key(tag)
    }
    fn outbound_fingerprint(&self, tag: &str) -> Option<String> {
        self.outbounds.get(tag).map(|node| format!("{node:?}"))
    }
    fn endpoint_fingerprint(&self, tag: &str) -> Option<String> {
        self.endpoints.get(tag).map(|node| format!("{node:?}"))
    }
    fn endpoint_state_directory(&self, tag: &str) -> Option<String> {
        match &self.endpoints.get(tag)?.kind {
            option::EndpointKind::Tailscale(options) => Some(options.state_directory.clone()),
            _ => None,
        }
    }
    fn static_outbound_exists(&self, tag: &str) -> bool {
        self.engine.options.outbounds.iter().any(|o| o.tag == tag)
    }
    fn static_endpoint_exists(&self, tag: &str) -> bool {
        self.engine.options.endpoints.iter().any(|e| e.tag == tag)
    }
    fn node_exists(&self, tag: &str) -> bool {
        tag == "Compatible"
            || self.static_outbound_exists(tag)
            || self.static_endpoint_exists(tag)
            || self.outbounds.contains_key(tag)
            || self.endpoints.contains_key(tag)
    }
    fn install_outbound(&mut self, node: group::PreparedDynamicNode) {
        let tag = node.tag().to_string();
        let body = node
            .downcast::<option::Outbound>()
            .expect("prepared outbound built by engine factory");
        self.outbounds.insert(tag, body);
    }
    fn install_endpoint(&mut self, node: group::PreparedDynamicNode) -> bool {
        let tag = node.tag().to_string();
        let body = node
            .downcast::<option::Endpoint>()
            .expect("prepared endpoint built by engine factory");
        self.endpoints.insert(tag, body).is_some()
    }
    fn remove_outbound(&mut self, tag: &str) -> bool {
        self.outbounds.remove(tag).is_some()
    }
    fn remove_endpoint(&mut self, tag: &str) -> bool {
        self.endpoints.remove(tag).is_some()
    }
    fn evict_session_pools(&self, tags: &[String]) {
        let mut anytls = self.engine.proto_cache.anytls_clients.lock().unwrap();
        let mut mux = self.engine.proto_cache.mux_clients.lock().unwrap();
        let mut http = self.engine.http_client.http_clients.lock().unwrap();
        for tag in tags {
            anytls.remove(tag);
            mux.remove(tag);
            http.remove(tag);
        }
    }
}

impl Engine {
    /// The assembled group manager (Phase 3d domain
    /// handle).
    pub fn group_manager(&self) -> &Arc<group::GroupManager> {
        &self.group
    }

    pub fn select(&self, group_tag: &str, member: &str) -> Result<(), CoreError> {
        self.group.select(group_tag, member)
    }

    pub(crate) fn resolve_group(&self, tag: &str, depth: usize) -> Result<String, CoreError> {
        self.group.resolve_group(tag, depth)
    }

    pub(crate) fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        self.group.resolve_group_network(tag, depth, network)
    }

    pub(crate) fn resolve_group_network_key(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
        key: Option<&(String, String)>,
    ) -> Result<String, CoreError> {
        self.group
            .resolve_group_network_key(tag, depth, network, key)
    }

    pub(crate) fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<adapter::InterruptHandle>> {
        adapter::GroupConnectionRegistry::register_group_connection(
            self.group.as_ref(),
            groups,
            external,
        )
    }

    pub(crate) fn wrap_group_stream(
        &self,
        stream: BoxStream,
        groups: &[String],
        external: bool,
    ) -> BoxStream {
        adapter::GroupConnectionRegistry::wrap_group_stream(
            self.group.as_ref(),
            stream,
            groups,
            external,
        )
    }

    pub(crate) fn wrap_group_packet(
        &self,
        conn: PacketConn,
        groups: &[String],
        external: bool,
    ) -> PacketConn {
        adapter::GroupConnectionRegistry::wrap_group_packet(
            self.group.as_ref(),
            conn,
            groups,
            external,
        )
    }

    pub(crate) fn urltest_touch_groups(self: &Arc<Self>, chain: &[String]) {
        self.group.urltest_touch_groups(chain);
    }

    pub(crate) async fn urltest_post_start(self: &Arc<Self>) {
        self.group.urltest_post_start().await;
    }

    /// A5: leaf dial/listen failure inside a group chain
    /// (route/conn.go deleteURLTestHistory): closed/canceled
    /// errors and local VPN refusals keep history. Other errors delete the
    /// leaf history and reselects the chain's urltest
    /// groups. `chain` is the GROUP_CHAIN snapshot (or the
    /// scope-owning chain when this dial created the scope).
    pub(crate) fn urltest_dial_failed(&self, chain: &[String], leaf: &str, error: &CoreError) {
        if common::is_closed_or_canceled(error)
            || common::error_class(&error.to_string()) == "egress-blocked"
        {
            return;
        }
        self.group.urltest_dial_failed(chain, leaf);
    }

    pub async fn urltest_check(
        self: &Arc<Self>,
        group_tag: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.group.urltest_check(group_tag).await
    }

    /// GET `url` through the named outbound/group's
    /// current leaf (SBR status-card exit-IP query).
    pub async fn fetch_via_outbound(
        self: &Arc<Self>,
        outbound: &str,
        url: &str,
    ) -> Result<String, CoreError> {
        self.group
            .fetch_via_member(outbound, url, std::time::Duration::from_secs(8))
            .await
    }

    /// GET `url` through the actual route rules (SBR
    /// status-card exit-IP query): a domestic IP-echo domain
    /// follows the domestic rule exit, a foreign one the
    /// foreign rule exit, exactly as app traffic would.
    /// Unlike fetch_via_outbound no selector is forced.
    pub async fn fetch_routed(self: &Arc<Self>, url: &str) -> Result<String, CoreError> {
        let parsed = group::probe::parse_probe_url(url)?;
        let fetch = async {
            let target = Target {
                host: parsed.host.clone(),
                port: parsed.port,
                network: "tcp".into(),
                inbound: String::new(),
                meta: Default::default(),
            };
            let mut stream = self
                .dial(&target)
                .await
                .map_err(|e| msg(format!("dial: {e}")))?;
            if parsed.scheme == "https" {
                let tls = group::probe::probe_tls_options();
                let (wrapped, _) = tls::tls::tls_wrap_alpn(stream, &tls, &parsed.host)
                    .await
                    .map_err(|e| msg(format!("tls: {e}")))?;
                stream = wrapped;
            }
            group::probe::fetch_http_get(&mut stream, &parsed).await
        };
        let result = tokio::time::timeout(std::time::Duration::from_secs(8), fetch)
            .await
            .map_err(|_| msg("fetch: timeout"))?;
        if let Err(error) = &result {
            self.log_tagged(
                common::LogLevel::Warn,
                "fetch",
                format!(
                    "fetchRouted {} failed: {}",
                    parsed.host,
                    group::probe_error_summary(&error.to_string())
                ),
            );
        }
        result
    }

    pub fn manual_delays(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.manual_delays(group_tag)
    }

    pub fn urltest_latencies(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.urltest_latencies(group_tag)
    }

    pub fn urltest_selected(&self, group_tag: &str) -> Option<String> {
        self.group.urltest_selected(group_tag)
    }

    pub fn urltest_selected_udp(&self, group_tag: &str) -> Option<String> {
        self.group.urltest_selected_udp(group_tag)
    }

    pub async fn group_delay_check(
        self: &Arc<Self>,
        group_tag: &str,
        url: &str,
        timeout: std::time::Duration,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.group.group_delay_check(group_tag, url, timeout).await
    }

    pub async fn loadbalance_check(
        self: &Arc<Self>,
        group_tag: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.group.loadbalance_check(group_tag).await
    }

    pub fn loadbalance_latencies(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.loadbalance_latencies(group_tag)
    }

    pub(crate) async fn probe_timeout(
        self: &Arc<Self>,
        member: &str,
        url: &str,
        timeout: std::time::Duration,
    ) -> Result<u16, CoreError> {
        self.group.probe_timeout(member, url, timeout).await
    }

    pub fn selections(&self) -> HashMap<String, String> {
        self.group.selections()
    }

    /// Merge explicit selections without select() side
    /// effects (log/hook/cache store): preview carry-over.
    pub fn extend_selections(&self, selections: HashMap<String, String>) {
        self.group.extend_selections(selections);
    }

    pub fn restore_selections(&self, selections: HashMap<String, String>) -> Result<(), CoreError> {
        self.group.restore_selections(selections)
    }

    pub fn group_members(&self, tag: &str) -> Vec<String> {
        self.group.group_members(tag)
    }

    pub fn provider_nodes(&self, tag: &str) -> Vec<String> {
        self.group.provider_nodes(tag)
    }

    pub fn provider_updated_at(&self, tag: &str) -> Option<std::time::SystemTime> {
        self.group.provider_updated_at(tag)
    }

    pub fn provider_subscription_info(&self, tag: &str) -> Option<http_client::SubscriptionInfo> {
        self.group.provider_subscription_info(tag)
    }

    pub fn close_providers(&self) {
        self.group.close_providers();
    }

    pub async fn close_providers_joined(&self, timeout: std::time::Duration) -> bool {
        self.group.close_providers_joined(timeout).await
    }

    pub(crate) fn load_inline_providers(&self) {
        self.group.load_inline_providers();
    }

    pub async fn start_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        self.group.start_providers().await
    }

    pub async fn refresh_provider(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        self.group.refresh_provider(tag).await
    }

    pub async fn provider_health_check(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<HashMap<String, u16>, CoreError> {
        self.group.provider_health_check(tag).await
    }

    pub fn provider_health(&self, tag: &str) -> HashMap<String, u16> {
        self.group.provider_health(tag)
    }
}

impl adapter::GroupContext for Engine {
    fn scope(&self) -> runtime::EngineScope {
        self.scope.clone()
    }

    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }

    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }

    fn outbound_log_tag(&self, tag: &str) -> String {
        Engine::outbound_log_tag(self, tag)
    }

    fn provider_log_tag(&self, tag: &str) -> String {
        Engine::provider_log_tag(self, tag)
    }

    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        // The engine Arc is recovered from the weak self
        // reference installed at construction; group work
        // holds the host strong while dialing, so the
        // upgrade cannot fail on this path.
        let engine = self
            .weak
            .lock()
            .unwrap()
            .upgrade()
            .expect("group dial after engine dropped");
        Box::pin(async move { engine.dial_leaf(tag, target, 0).await })
    }

    fn member_supports_network(&self, tag: &str, network: &str) -> bool {
        Engine::member_supports_network(self, tag, network)
    }

    fn tls_wrap_probe<'a>(
        &'a self,
        stream: BoxStream,
        tls: &'a common::TlsOptions,
        server: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(BoxStream, Option<String>), CoreError>> {
        Box::pin(async move { tls::tls::tls_wrap_alpn(stream, tls, server).await })
    }
}

impl group::DynamicNodeFactory for Engine {
    fn prepare_outbound(&self, node: option::Outbound) -> group::PreparedDynamicNode {
        // Dependency ordering validation inputs
        // (UpdateNodes visit): detour + group members.
        let mut dependencies = Vec::new();
        if let Some(detour) = option::outbound_detour(&node.kind) {
            if !detour.is_empty() {
                dependencies.push(detour.to_string());
            }
        }
        match &node.kind {
            OutboundKind::Selector { outbounds, .. }
            | OutboundKind::UrlTest { outbounds, .. }
            | OutboundKind::LoadBalance { outbounds, .. } => {
                dependencies.extend(outbounds.iter().cloned())
            }
            _ => {}
        }
        group::PreparedDynamicNode::new(node.tag.clone(), format!("{node:?}"), dependencies, node)
    }

    fn prepare_endpoint(&self, endpoint: option::Endpoint) -> group::PreparedDynamicNode {
        let mut dependencies = Vec::new();
        if let Some(detour) = endpoint.detour() {
            if !detour.is_empty() {
                dependencies.push(detour.to_string());
            }
        }
        group::PreparedDynamicNode::new(
            endpoint.tag.clone(),
            format!("{endpoint:?}"),
            dependencies,
            endpoint,
        )
    }

    fn with_dynamic_registry(
        &self,
        apply: group::RegistryApply<'_>,
    ) -> Result<Vec<String>, CoreError> {
        let outbounds = self.dynamic_nodes.outbounds.lock().unwrap();
        let endpoints = self.dynamic_nodes.endpoints.lock().unwrap();
        let mut session = DynamicRegistrySession {
            engine: self,
            outbounds,
            endpoints,
        };
        apply(&mut session)
    }
}

impl group::GroupHost for Engine {
    fn parse_subscription_nodes(&self, content: &str) -> Result<common::SubscriptionNodes, String> {
        option::parse_subscription_nodes(content).map_err(|e| e.to_string())
    }

    fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        Engine::kind_clone(self, tag)
    }

    fn is_endpoint(&self, tag: &str) -> bool {
        Engine::is_endpoint(self, tag)
    }

    fn endpoint_type_name(&self, tag: &str) -> Option<&'static str> {
        if let Some(endpoint) = self.options.endpoints.iter().find(|e| e.tag == tag) {
            return Some(endpoint.type_name());
        }
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .get(tag)
            .map(|endpoint| endpoint.type_name())
    }

    fn providers(&self) -> Vec<option::Provider> {
        self.options.providers.clone()
    }

    fn provider_kind(&self, tag: &str) -> Option<option::ProviderKind> {
        self.options
            .providers
            .iter()
            .find(|p| p.tag == tag)
            .map(|p| p.kind.clone())
    }

    fn default_domain_resolver_server(&self) -> Option<String> {
        self.options
            .route
            .default_domain_resolver
            .as_ref()
            .and_then(|r| r.server.clone())
    }

    fn resolve_http_client(
        &self,
        reference: &Option<option::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError> {
        Engine::resolve_http_client(self, reference, download_detour)
    }

    fn http_get<'a>(
        &'a self,
        url: &'a str,
        user_agent: Option<&'a str>,
        etag: &'a str,
        transport: &'a http_client::HttpTransport,
    ) -> adapter::BoxFuture<'a, Result<http_client::HttpResponse, CoreError>> {
        let engine = self
            .weak
            .lock()
            .unwrap()
            .upgrade()
            .expect("provider fetch after engine dropped");
        let url = url.to_string();
        let user_agent = user_agent
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(service::services::clash_version);
        let etag = etag.to_string();
        let transport = transport.clone();
        Box::pin(async move {
            engine
                .http_get(&url, Some(&user_agent), &etag, &transport)
                .await
        })
    }

    fn cache_file_exists(&self) -> bool {
        self.cache_file().is_some()
    }

    fn cache_load_subscription(&self, tag: &str) -> Option<adapter::SavedBinary> {
        self.cache_file()
            .and_then(|cache| cache.load_subscription(tag))
    }

    fn cache_save_subscription(&self, tag: &str, value: &adapter::SavedBinary) {
        if let Some(cache) = self.cache_file() {
            cache.save_subscription(tag, value);
        }
    }

    fn cache_save_subscription_checked(
        &self,
        tag: &str,
        value: &adapter::SavedBinary,
    ) -> Result<(), CoreError> {
        self.cache_file()
            .ok_or_else(|| common::msg("provider cache closed"))?
            .save_subscription_checked(tag, value)
    }

    fn cache_store_selected(&self, group_tag: &str, member: &str) {
        if let Some(cache) = self.cache_file() {
            cache.store_selected(group_tag, member);
        }
    }

    fn fire_select_hook(&self, group_tag: &str, member: &str) {
        Engine::fire_select_hook(self, group_tag, member);
    }

    fn update_references(&self) {
        Engine::update_references(self);
    }
}
