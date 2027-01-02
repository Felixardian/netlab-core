// Phase 3e assembly:
// the route domain lives in crates/route; the engine is
// the composition root. It injects the configuration
// snapshot, rule UUID/disabled state and static
// find-process/gateway-MAC levels at construction, then
// itself as the host contract — adapter::RouteContext
// (group resolution, DNS queries, FakeIP reverse
// mapping, host-environment filling, cache file,
// log/scope narrow contract) plus route::RouteHost
// (configuration-typed kind/endpoint clones and
// http-client resolution for rule-set fetches). The
// wrappers keep the existing engine-internal and public
// call signatures unchanged; all route matching,
// rule-set, geo and reference semantics live in the
// crate. DNS/Route never hold each other's state: DNS
// queries and rule-set metadata validation cross this
// assembly, and the DNS conditions matcher stays an
// injected closure over the engine (Phase 3c).

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// The assembled route manager (Phase 3e domain
    /// handle).
    pub fn route_manager(&self) -> &Arc<route::RouteManager> {
        &self.route
    }

    pub fn route_decision(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route.route_decision(target)
    }

    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route.route(target)
    }

    pub(crate) fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<adapter::RoutePlan, CoreError> {
        self.route.route_plan(target, from_index, allow_sniff)
    }

    pub async fn route_async(
        self: &Arc<Self>,
        target: &mut Target,
    ) -> Result<adapter::RoutePlan, CoreError> {
        self.route.route_async(target).await
    }

    pub(crate) async fn apply_resolve(
        self: &Arc<Self>,
        target: &mut Target,
        req: &adapter::ResolveRequest,
    ) -> Result<(), CoreError> {
        self.route.apply_resolve(target, req).await
    }

    pub(crate) fn promote_route_only_addresses(
        &self,
        target: &mut Target,
        plan: &adapter::RoutePlan,
    ) {
        self.route.promote_route_only_addresses(target, plan);
    }

    pub(crate) fn default_outbound_tag(&self) -> String {
        self.route.default_outbound_tag()
    }

    pub(crate) fn is_pass_outbound(&self, tag: &str) -> bool {
        self.route.is_pass_outbound(tag)
    }

    pub(crate) fn reject_effective_method(
        &self,
        kind: &'static str,
        rule_index: usize,
        method: option::RejectMethod,
        no_drop: bool,
    ) -> option::RejectMethod {
        self.route
            .reject_effective_method(kind, rule_index, method, no_drop)
    }

    pub(crate) fn rule_matches(&self, rule: &option::Rule, target: &Target) -> bool {
        self.route.rule_matches(rule, target)
    }

    pub fn conditions_match(
        &self,
        conditions: &option::Conditions,
        target: &Target,
        match_source: bool,
    ) -> bool {
        self.route
            .conditions_match(conditions, target, match_source)
    }

    pub async fn start_rule_sets(self: &Arc<Self>) -> Result<(), CoreError> {
        self.route.start_rule_sets().await
    }

    pub async fn refresh_rule_set(self: &Arc<Self>, tag: &str) -> Result<(), CoreError> {
        self.route.refresh_rule_set(tag).await
    }

    pub fn close_rule_sets(&self) {
        self.route.close_rule_sets();
    }

    pub fn rule_sets_cancel(&self) -> Arc<tokio::sync::Notify> {
        self.route.rule_sets_cancel()
    }

    pub fn rule_set_loaded(&self, tag: &str) -> bool {
        self.route.rule_set_loaded(tag)
    }

    pub fn rule_set_last_updated(&self, tag: &str) -> Option<std::time::SystemTime> {
        self.route.rule_set_last_updated(tag)
    }

    pub(crate) fn route_address_set_prefixes(
        &self,
        include_tags: &[String],
        exclude_tags: &[String],
    ) -> Result<(Vec<String>, Vec<String>), CoreError> {
        self.route
            .route_address_set_prefixes(include_tags, exclude_tags)
    }

    pub fn rule_set_metadata(&self, tag: &str) -> Option<adapter::RuleSetMetadata> {
        self.route.rule_set_metadata(tag)
    }

    pub fn install_rule_set(&self, tag: &str, state: route::RuleSetState) -> Result<(), CoreError> {
        self.route.install_rule_set(tag, state)
    }

    pub fn rule_set_rule_count(&self, tag: &str) -> usize {
        self.route.rule_set_rule_count(tag)
    }

    pub(crate) fn all_endpoints(&self) -> Vec<option::Endpoint> {
        self.route.all_endpoints()
    }

    pub(crate) fn update_references(&self) {
        self.route.update_references();
    }

    pub(crate) fn endpoint_keep_idle(&self, tag: &str) -> bool {
        self.route.endpoint_keep_idle(tag)
    }

    /// Register a running endpoint node under `tag`;
    /// exposed for the reference keep-idle regression
    /// test, which formerly inserted into wg_clients
    /// directly (Phase 3e).
    #[doc(hidden)]
    pub async fn insert_running_endpoint(&self, tag: &str, node: Arc<dyn adapter::Endpoint>) {
        self.proto_cache
            .wg_clients
            .lock()
            .await
            .insert(tag.to_string(), node);
    }
}

impl adapter::RouteContext for Engine {
    fn scope(&self) -> runtime::EngineScope {
        self.scope.clone()
    }

    fn log_tagged(&self, level: common::LogLevel, tag: &str, message: String) {
        Engine::log_tagged(self, level, tag, message);
    }

    fn log_enabled(&self, level: common::LogLevel) -> bool {
        Engine::log_enabled(self, level)
    }

    fn fakeip_reverse(&self, ip: IpAddr) -> Option<String> {
        self.dns.dns_state.fakeip_reverse(ip)
    }

    fn with_host_environment(&self, target: &Target) -> Target {
        Engine::with_host_environment(self, target)
    }

    fn resolve_group_network(&self, tag: &str, network: &str) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, 0, network)
    }

    fn resolve_group_for_target(&self, tag: &str, target: &Target) -> Result<String, CoreError> {
        self.group.resolve_group_for_target(tag, target)
    }

    fn group_selection(&self, tag: &str) -> Option<String> {
        self.group.selection(tag)
    }

    fn group_members(&self, tag: &str) -> Vec<String> {
        Engine::group_members(self, tag)
    }

    fn urltest_selected(&self, tag: &str) -> Option<String> {
        Engine::urltest_selected(self, tag)
    }

    fn urltest_selected_udp(&self, tag: &str) -> Option<String> {
        Engine::urltest_selected_udp(self, tag)
    }

    fn dns_timeout(&self) -> std::time::Duration {
        Engine::dns_timeout(self)
    }

    fn resolve_route_action<'a>(
        &'a self,
        host: &'a str,
        inbound: &'a str,
        request: &'a adapter::ResolveRequest,
    ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
        self.scoped_box(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain_with_options(
                    host,
                    request.server.as_deref(),
                    request.strategy.as_deref(),
                    inbound,
                    true,
                    &dns::ResolveQueryOptions {
                        disable_cache: request.disable_cache,
                        disable_optimistic_cache: request.disable_optimistic_cache,
                        rewrite_ttl: request.rewrite_ttl,
                        client_subnet: request.client_subnet.clone(),
                    },
                )
                .await
        })
    }

    fn dns_preferred_by(&self, domain: &str) -> Vec<String> {
        Engine::dns_preferred_by(self, domain)
    }

    fn endpoint_preferred(
        &self,
        tag: &str,
        network: &str,
        domain: &str,
        addresses: &[std::net::IpAddr],
    ) -> bool {
        // Snapshot the running node without holding the
        // registry across the checker; a start in flight
        // (table locked) reads as not preferred, matching
        // the not-configured/not-ready gate upstream.
        let node = {
            let Ok(clients) = self.proto_cache.wg_clients.try_lock() else {
                return false;
            };
            clients.get(tag).cloned()
        };
        let Some(node) = node else {
            return false;
        };
        (!domain.is_empty() && node.preferred_domain(domain))
            || addresses
                .iter()
                .any(|address| node.preferred_address(network, *address))
    }

    fn validate_rule_set_metadata_update(
        &self,
        tag: &str,
        metadata: adapter::RuleSetMetadata,
    ) -> Result<(), CoreError> {
        Engine::validate_rule_set_metadata_update(self, tag, metadata)
    }

    fn dns_rule_disabled(&self, index: usize) -> bool {
        Engine::dns_rule_disabled(self, index)
    }

    fn clash_mode(&self) -> String {
        Engine::clash_mode(self)
    }

    fn cache_file_exists(&self) -> bool {
        self.cache_file().is_some()
    }

    fn cache_load_rule_set(&self, tag: &str) -> Option<adapter::SavedBinary> {
        self.cache_file().and_then(|cache| cache.load_rule_set(tag))
    }

    fn cache_save_rule_set(&self, tag: &str, value: &adapter::SavedBinary) {
        if let Some(cache) = self.cache_file() {
            cache.save_rule_set(tag, value);
        }
    }

    fn cache_touch_rule_set(&self, tag: &str, last_updated_unix: i64, url_hash: &[u8]) -> bool {
        self.cache_file()
            .is_some_and(|cache| cache.touch_rule_set(tag, last_updated_unix, url_hash))
    }

    fn running_endpoints(
        &self,
        tags: &[String],
    ) -> Option<Vec<(String, Arc<dyn adapter::Endpoint>)>> {
        // Snapshot running nodes without holding wg_clients
        // across set_keep_idle (suspend/resume callbacks);
        // None while a start holds the table, exactly as
        // the former reference update behaved.
        let clients = self.proto_cache.wg_clients.try_lock().ok()?;
        Some(
            tags.iter()
                .filter_map(|tag| clients.get(tag).map(|node| (tag.clone(), node.clone())))
                .collect(),
        )
    }
}

impl route::RouteHost for Engine {
    fn parse_plain_rule_set(&self, content: &[u8]) -> Result<Vec<common::HeadlessRule>, String> {
        option::parse_plain_rule_set(content).map_err(|e| e.to_string())
    }

    fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        Engine::kind_clone(self, tag)
    }

    fn endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        Engine::endpoint_clone(self, tag)
    }

    fn dynamic_endpoints(&self) -> Vec<option::Endpoint> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect()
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
            .expect("rule-set fetch after engine dropped");
        let url = url.to_string();
        let user_agent = user_agent.map(str::to_string);
        let etag = etag.to_string();
        let transport = transport.clone();
        Box::pin(async move {
            engine
                .http_get(&url, user_agent.as_deref(), &etag, &transport)
                .await
        })
    }
}
