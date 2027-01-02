// Phase 3g-1 assembly: the service domain (service runtimes,
// clash_api/cache_file/NTP/v2ray_api/observability,
// certificate providers, bbolt cache layout) lives in
// crates/service; the engine is the composition root.
// It injects the configuration snapshot, shared
// logger/scope handles and initial clash mode at
// construction, then itself weakly as the host
// contract (service::ServiceHost narrow
// queries/snapshots + explicit commands, plus
// adapter::TailscaleServiceNode over the concrete
// tailscale endpoint). Phase 3g-2 moved the UI
// config-document transforms (service::ui), the
// CommandServer ui_* runtime diagnostics
// (service::ui_runtime) and the CommandServer
// snapshot implementation into the service crate,
// with the contract records/callbacks in
// adapter::host; the engine keeps only the host-hook
// registry (freeze §4: clash-mode/select hooks,
// config-reload checker/notify, owner finder/cache)
// and these facade delegations. The wrappers keep
// the existing engine/box/ffi call signatures
// unchanged; all service semantics live in the crate.

#[allow(unused_imports)]
use super::*;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime};

impl Engine {
    /// The assembled service manager (Phase 3g-1
    /// domain handle).
    pub fn service_manager(&self) -> &Arc<service::ServiceManager> {
        &self.service
    }

    /// common/stun Run (cmd/sing-box tools stun),
    /// delegated to the service manager.
    pub async fn stun_test(
        self: &Arc<Self>,
        server: &str,
        outbound_tag: &str,
        on_progress: &mut (dyn FnMut(i32, &str, i32) + Send),
    ) -> Result<service::service_runtime::StunTestResult, String> {
        self.service
            .stun_test(server, outbound_tag, on_progress)
            .await
    }

    /// common/networkquality Run (cmd/sing-box tools
    /// networkquality), delegated to the service
    /// manager.
    #[allow(clippy::too_many_arguments)]
    pub async fn network_quality_test(
        self: &Arc<Self>,
        config_url: &str,
        outbound_tag: &str,
        serial: bool,
        max_runtime_seconds: i32,
        http3: bool,
        on_progress: &mut (dyn FnMut(i32, i64, i64, i32, i32, i32) + Send),
    ) -> Result<service::service_runtime::NetworkQualityResult, String> {
        self.service
            .network_quality_test(
                config_url,
                outbound_tag,
                serial,
                max_runtime_seconds,
                http3,
                on_progress,
            )
            .await
    }

    pub fn logger(&self) -> &Arc<common::Logger> {
        self.service.logger()
    }

    pub(crate) fn log(&self, level: common::LogLevel, message: impl Into<String>) {
        self.logger.log(level, message);
    }

    pub fn log_tagged(&self, level: common::LogLevel, tag: &str, message: impl Into<String>) {
        self.service.log_tagged(level, tag, message);
    }

    /// Filter check for lazy log call sites: formatting a
    /// filtered-out debug line must cost nothing.
    pub fn log_enabled(&self, level: common::LogLevel) -> bool {
        self.logger.would_log(level)
    }

    /// Filter first, format only when emitted.
    pub fn log_tagged_lazy(
        &self,
        level: common::LogLevel,
        tag: &str,
        message: impl FnOnce() -> String,
    ) {
        self.logger.log_tagged_lazy(level, tag, message);
    }

    pub fn inbound_log_tag(&self, tag: &str) -> String {
        self.service.inbound_log_tag(tag)
    }

    pub fn outbound_log_tag(&self, tag: &str) -> String {
        self.service.outbound_log_tag(tag)
    }

    pub fn service_log_tag(&self, tag: &str) -> String {
        self.service.service_log_tag(tag)
    }

    pub fn dns_server_log_tag(&self, tag: &str) -> String {
        self.service.dns_server_log_tag(tag)
    }

    pub fn provider_log_tag(&self, tag: &str) -> String {
        self.service.provider_log_tag(tag)
    }

    pub fn clash_mode(&self) -> String {
        self.service.clash_mode()
    }

    pub fn clash_mode_list(&self) -> Vec<String> {
        self.service.clash_mode_list()
    }

    pub fn set_clash_mode(&self, new_mode: &str) {
        self.service.set_clash_mode(new_mode);
    }

    pub(crate) fn cache_file(&self) -> Option<Arc<service::services::CacheFile>> {
        self.service.cache_file()
    }

    pub fn clear_dns_cache(&self) {
        self.service.clear_dns_cache();
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        self.service.traffic_totals()
    }

    pub fn ntp_status(&self) -> service::services::NtpStatus {
        self.service.ntp_status()
    }

    pub fn time_now(&self) -> SystemTime {
        self.service.time_now()
    }

    pub fn time_offset_nanos(&self) -> Option<i64> {
        self.service.time_offset_nanos()
    }

    pub fn clash_api_addr(&self) -> Option<SocketAddr> {
        self.service.clash_api_addr()
    }

    pub fn service_addrs(&self) -> Vec<SocketAddr> {
        self.service.service_addrs()
    }

    pub async fn start_services(self: &Arc<Self>) -> Result<(), CoreError> {
        self.service.start_services().await
    }

    pub fn close_ntp(&self) {
        self.service.close_ntp();
    }

    pub fn ntp_closed(&self) -> bool {
        self.service.ntp_closed()
    }

    pub async fn ntp_sync_once(
        self: &Arc<Self>,
    ) -> Result<service::services::NtpStatus, CoreError> {
        self.service.ntp_sync_once().await
    }

    pub fn set_credential_proxy_upstream(&self, tag: &str, base: &str) {
        self.service.set_credential_proxy_upstream(tag, base);
    }

    pub fn oom_pressure(&self) -> u8 {
        self.service.oom_pressure()
    }

    pub fn set_under_network_extension(&self, enabled: bool) {
        self.service.set_under_network_extension(enabled);
    }

    pub fn set_oom_recorder_path(&self, base_path: &str) -> Result<(), CoreError> {
        self.service.set_oom_recorder_path(base_path)
    }

    pub fn write_oom_report(&self) -> Result<String, CoreError> {
        self.service.write_oom_report()
    }

    pub fn started_at_unix(&self) -> u64 {
        self.service.started_at_unix()
    }

    pub fn service_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.service.service_addr(tag)
    }

    pub(crate) fn ssm_state(
        &self,
        inbound_tag: &str,
    ) -> Option<Arc<service::service_runtime::SsmState>> {
        self.service.ssm_state(inbound_tag)
    }

    pub(crate) fn ssm_tracker(
        &self,
        inbound_tag: &str,
    ) -> Option<Arc<dyn adapter::TrafficTracker>> {
        self.service.ssm_tracker(inbound_tag)
    }

    pub(crate) fn track_connection(
        self: &Arc<Self>,
        stream: BoxStream,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> BoxStream {
        self.service
            .track_connection(stream, target, leaf, matched_rule)
    }

    pub(crate) fn track_packet_connection(
        self: &Arc<Self>,
        conn: adapter::PacketConn,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> adapter::PacketConn {
        self.service
            .track_packet_connection(conn, target, leaf, matched_rule)
    }

    pub(crate) fn new_flow_tracker(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<dyn adapter::FlowTracker> {
        self.service.new_flow_tracker(target, leaf, matched_rule)
    }

    // -- Host-hook registry (freeze §4, engine-owned)
    //    and CommandServer facade (Phase 3g-2:
    //    implementation in crates/service, contract
    //    records in adapter::host) --

    pub fn set_clash_mode_hook(&self, hook: Option<adapter::ClashModeHook>) {
        *self.clash_mode_hook.lock().unwrap() = hook;
    }

    pub fn set_select_hook(&self, hook: Option<adapter::SelectHook>) {
        *self.select_hook.lock().unwrap() = hook;
    }

    /// Install the ConfigChecker enabling clash PUT /configs
    /// reload (CLI run host only).
    pub fn set_config_reload_checker(&self, checker: Option<adapter::ConfigReloadChecker>) {
        *self.config_reload_checker.lock().unwrap() = checker;
    }

    /// Woken after a successful PUT /configs check; the run
    /// loop treats it like SIGHUP (router.Reload reloadChan).
    pub fn config_reload_notify(&self) -> Arc<tokio::sync::Notify> {
        self.config_reload_notify.clone()
    }

    /// `None` = reload not mounted (no checker, PUT answers
    /// 405); otherwise the checker's verdict.
    pub(crate) fn has_config_reload_checker(&self) -> bool {
        self.config_reload_checker.lock().unwrap().is_some()
    }

    pub(crate) fn check_config_reload(&self) -> Option<Result<(), String>> {
        let checker = self.config_reload_checker.lock().unwrap().clone()?;
        Some(checker())
    }

    pub(crate) fn request_config_reload(&self) {
        self.config_reload_notify.notify_one();
    }

    pub fn set_owner_finder(&self, finder: Option<adapter::OwnerFinder>) {
        *self.platform.owner_finder.lock().unwrap() = finder;
        self.invalidate_owner_cache();
    }

    pub(crate) fn fire_clash_mode_hook(&self, mode: &str) {
        if let Some(hook) = self.clash_mode_hook.lock().unwrap().clone() {
            hook(mode);
        }
    }

    pub(crate) fn fire_select_hook(&self, group: &str, member: &str) {
        if let Some(hook) = self.select_hook.lock().unwrap().clone() {
            hook(group, member);
        }
    }

    /// All static outbounds plus provider-injected nodes and
    /// endpoints (libbox `CommandOutbounds`).
    pub fn outbounds_info(&self) -> Vec<adapter::OutboundInfo> {
        self.service.outbounds_info()
    }

    /// Selector/urltest/loadbalance groups with members,
    /// current selection and known delays (libbox
    /// `CommandGroup`).
    pub fn groups_info(&self) -> Vec<adapter::GroupInfo> {
        self.service.groups_info()
    }

    pub fn providers_info(&self) -> Vec<adapter::ProviderInfo> {
        self.service.providers_info()
    }

    pub fn rule_sets_info(&self) -> Vec<adapter::RuleSetInfo> {
        self.service.rule_sets_info()
    }

    /// Tracked connections (libbox `CommandConnections`).
    pub fn connections_info(&self) -> Vec<adapter::ConnectionSnapshot> {
        self.service.connections_info()
    }

    /// Close one tracked connection by id (libbox
    /// `CommandClient.CloseConnection`); false when unknown.
    pub fn close_connection(&self, id: &str) -> bool {
        self.service.close_connection(id)
    }

    pub fn close_all_connections(&self) {
        self.service.close_all_connections();
    }

    /// Inbound tags by type, for host status display.
    pub fn inbounds_info(&self) -> Vec<adapter::OutboundInfo> {
        self.service.inbounds_info()
    }

    pub fn has_tun_inbound(&self) -> bool {
        self.service.has_tun_inbound()
    }

    /// `ListUIDNSTransports`.
    pub fn ui_list_dns_transports(&self) -> String {
        self.service.ui_list_dns_transports()
    }

    /// SBR local observation. JSON encoding happens after releasing the LRU lock.
    pub fn ui_dns_cache(&self, offset: usize, limit: usize) -> String {
        let state = &self.dns.dns_state;
        let (total, rows) = state.inspect_cache(offset, limit);
        let sample = state.last_exchange_sample();
        let entries: Vec<_> = rows
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "name": row.name, "type": row.qtype, "transport": row.transport,
                    "ttl": row.ttl, "answers": row.answers, "rcode": row.rcode,
                })
            })
            .collect();
        serde_json::json!({
            "total": total, "entries": entries,
            "latencyMs": sample.map(|s| s.0),
            "failed": sample.map(|s| s.1),
        })
        .to_string()
    }

    /// `ClearUIDNSCache`.
    pub fn ui_clear_dns_cache(&self) {
        self.service.ui_clear_dns_cache();
    }

    /// `QueryUIDNS`.
    pub async fn ui_query_dns(self: &Arc<Self>, request_json: &str) -> Result<String, CoreError> {
        self.service.clone().ui_query_dns(request_json).await
    }

    /// `TestUIRouteMatch`.
    pub async fn ui_test_route_match(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        self.service.clone().ui_test_route_match(request_json).await
    }

    /// `ProbeUIEndpoint`.
    pub async fn ui_probe_endpoint(
        self: &Arc<Self>,
        request_json: &str,
    ) -> Result<String, CoreError> {
        self.service.clone().ui_probe_endpoint(request_json).await
    }
}

/// Concrete tailscale endpoint as the service
/// domain's node contract (adapter::service).
struct TailscaleServiceNodeAdapter(Arc<endpoint::tailscale::TailscaleEndpoint>);

impl adapter::TailscaleServiceNode for TailscaleServiceNodeAdapter {
    fn management_status(
        &self,
    ) -> adapter::BoxFuture<'_, Result<adapter::service::ManagementStatus, CoreError>> {
        Box::pin(async move { self.0.management_status() })
    }
    fn select_exit<'a>(&'a self, id: &'a str) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(self.0.select_exit(id))
    }
    fn change_login(&self, logout: bool) -> adapter::BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(self.0.change_login(logout))
    }
    fn ping(
        &self,
        ip: std::net::IpAddr,
    ) -> adapter::BoxFuture<'_, Result<std::time::Duration, CoreError>> {
        Box::pin(self.0.ping(ip))
    }
    fn managed_certificate<'a>(
        &'a self,
        domain: &'a str,
        minimum: std::time::Duration,
    ) -> adapter::BoxFuture<'a, Result<(String, String), CoreError>> {
        Box::pin(self.0.managed_certificate(domain, minimum))
    }

    fn status<'a>(
        &'a self,
    ) -> adapter::BoxFuture<'a, Result<adapter::TailscaleServiceStatus, CoreError>> {
        Box::pin(async move {
            let status = self.0.status().await?;
            Ok(adapter::TailscaleServiceStatus {
                state: status.state,
                cert_domains: status.cert_domains,
            })
        })
    }

    fn cert_pair<'a>(
        &'a self,
        domain: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(String, String), CoreError>> {
        Box::pin(async move { self.0.cert_pair(domain).await })
    }

    fn node_keys<'a>(&'a self) -> adapter::BoxFuture<'a, Result<Vec<[u8; 32]>, CoreError>> {
        Box::pin(async move { self.0.node_keys().await })
    }

    fn ssh_session<'a>(
        &'a self,
        request_json: String,
    ) -> adapter::BoxFuture<'a, Result<adapter::TailscaleSession, CoreError>> {
        Box::pin(async move {
            let request: serde_json::Value =
                serde_json::from_str(&request_json).unwrap_or(serde_json::Value::Null);
            let session = self.0.ssh_session(request).await?;
            let (reader, writer) = session.split();
            Ok((
                Box::pin(reader) as adapter::TailscaleSessionReader,
                Box::pin(writer) as adapter::TailscaleSessionWriter,
            ))
        })
    }

    fn taildrop_send<'a>(
        &'a self,
        request_json: String,
    ) -> adapter::BoxFuture<'a, Result<adapter::TailscaleSession, CoreError>> {
        Box::pin(async move {
            let request: serde_json::Value =
                serde_json::from_str(&request_json).unwrap_or(serde_json::Value::Null);
            let session = self.0.taildrop_send(request).await?;
            let (reader, writer) = session.split();
            Ok((
                Box::pin(reader) as adapter::TailscaleSessionReader,
                Box::pin(writer) as adapter::TailscaleSessionWriter,
            ))
        })
    }
}

impl service::ServiceHost for Engine {
    fn platform_host(&self) -> bool {
        self.platform_host.load(Ordering::Relaxed)
    }

    fn logger_error(&self) -> Option<String> {
        self.logger_error.lock().unwrap().clone()
    }

    fn cert_store_error(&self) -> Option<String> {
        self.cert_store_error.lock().unwrap().clone()
    }

    fn fire_clash_mode_hook(&self, mode: &str) {
        Engine::fire_clash_mode_hook(self, mode);
    }

    fn update_references(&self) {
        Engine::update_references(self);
    }

    fn has_config_reload_checker(&self) -> bool {
        Engine::has_config_reload_checker(self)
    }

    fn check_config_reload(&self) -> Option<Result<(), String>> {
        Engine::check_config_reload(self)
    }

    fn request_config_reload(&self) {
        Engine::request_config_reload(self);
    }

    fn validate_dns_startup(&self) -> Result<(), CoreError> {
        Engine::validate_dns_startup(self)
    }

    fn start_network_namespaces(&self) -> Result<(), CoreError> {
        Engine::start_network_namespaces(self)
    }

    fn start_http_client_manager(&self) -> Result<(), CoreError> {
        Engine::start_http_client_manager(self)
    }

    fn kind_clone(&self, tag: &str) -> Option<OutboundKind> {
        Engine::kind_clone(self, tag)
    }

    fn endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        Engine::endpoint_clone(self, tag)
    }

    fn all_endpoints(&self) -> Vec<option::Endpoint> {
        Engine::all_endpoints(self)
    }

    fn dynamic_endpoint_clone(&self, tag: &str) -> Option<option::Endpoint> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .get(tag)
            .cloned()
    }

    fn dynamic_endpoint_exists(&self, tag: &str) -> bool {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .contains_key(tag)
    }

    fn dynamic_outbound_tags(&self) -> Vec<String> {
        self.dynamic_nodes
            .outbounds
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    fn dynamic_endpoint_tags(&self) -> Vec<String> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    fn dynamic_outbounds_info(&self) -> Vec<(String, String)> {
        self.dynamic_nodes
            .outbounds
            .lock()
            .unwrap()
            .values()
            .map(|o| (o.tag.clone(), o.kind.type_name().to_string()))
            .collect()
    }

    fn dynamic_endpoints_info(&self) -> Vec<(String, String)> {
        self.dynamic_nodes
            .endpoints
            .lock()
            .unwrap()
            .values()
            .map(|e| (e.tag.clone(), e.type_name().to_string()))
            .collect()
    }

    fn real_tag(&self, tag: &str) -> String {
        self.group.real_tag(tag)
    }

    fn group_members(&self, tag: &str) -> Vec<String> {
        self.group.group_members(tag)
    }

    fn select(&self, group_tag: &str, member: &str) -> Result<(), CoreError> {
        self.group.select(group_tag, member)
    }

    fn urltest_check<'a>(
        &'a self,
        group_tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<HashMap<String, u16>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.urltest_check(group_tag).await
        })
    }

    fn record_urltest_history(&self, tag: &str, delay: Option<u16>) {
        self.group.record_urltest_history(tag, delay);
    }

    fn urltest_history_entry(&self, tag: &str) -> Option<Option<(i64, u16)>> {
        self.group.urltest_history_entry(tag)
    }

    fn urltest_latencies(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.urltest_latencies(group_tag)
    }

    fn loadbalance_latencies(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.loadbalance_latencies(group_tag)
    }

    fn provider_nodes(&self, tag: &str) -> Vec<String> {
        self.group.provider_nodes(tag)
    }

    fn provider_subscription_info(&self, tag: &str) -> Option<http_client::SubscriptionInfo> {
        self.group.provider_subscription_info(tag)
    }

    fn refresh_provider<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.refresh_provider(tag).await
        })
    }

    fn provider_health_check<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<HashMap<String, u16>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.provider_health_check(tag).await
        })
    }

    fn provider_health(&self, tag: &str) -> HashMap<String, u16> {
        self.group.provider_health(tag)
    }

    fn providers_initial_loaded(&self) -> bool {
        self.group.providers_initial_loaded()
    }

    fn wait_providers_initial_loaded<'a>(&'a self) -> adapter::BoxFuture<'a, ()> {
        Box::pin(async move {
            self.group.wait_providers_initial_loaded().await;
        })
    }

    fn member_supports_network(&self, tag: &str, network: &str) -> bool {
        Engine::member_supports_network(self, tag, network)
    }

    fn default_outbound_tag(&self) -> String {
        Engine::default_outbound_tag(self)
    }

    fn group_test_link(&self, group_tag: &str) -> Option<String> {
        self.group.group_test_link(group_tag)
    }

    fn group_delay_check<'a>(
        &'a self,
        group_tag: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> adapter::BoxFuture<'a, Result<HashMap<String, u16>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.group_delay_check(group_tag, url, timeout).await
        })
    }

    fn probe_timeout<'a>(
        &'a self,
        member: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> adapter::BoxFuture<'a, Result<u16, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.probe_timeout(member, url, timeout).await
        })
    }

    fn member_descriptor(&self, member: &str) -> String {
        group::member_descriptor(&self.group, member)
    }

    fn probe_error_summary(&self, error: &str) -> String {
        group::probe_error_summary(error)
    }

    fn extend_selections(&self, restored: HashMap<String, String>) {
        self.group.extend_selections(restored);
    }

    fn selection(&self, group_tag: &str) -> Option<String> {
        self.group.selection(group_tag)
    }

    fn urltest_selected(&self, group_tag: &str) -> Option<String> {
        self.group.urltest_selected(group_tag)
    }

    fn manual_delays(&self, group_tag: &str) -> HashMap<String, u16> {
        self.group.manual_delays(group_tag)
    }

    fn provider_updated_at(&self, tag: &str) -> Option<SystemTime> {
        self.group.provider_updated_at(tag)
    }

    fn record_manual_delay(&self, group_tag: &str, member: &str, delay: Option<u16>) {
        self.group.record_manual_delay(group_tag, member, delay);
    }

    fn manual_delay_any(&self, member: &str) -> Option<u16> {
        self.group.manual_delay_any(member)
    }

    fn manual_delays_flat(&self) -> Vec<(String, u16)> {
        self.group.manual_delays_flat()
    }

    fn urltest_history_snapshot(&self) -> HashMap<String, Option<(i64, u16)>> {
        self.group.urltest_history_snapshot()
    }

    fn dns_rule_disabled(&self, index: usize) -> bool {
        Engine::dns_rule_disabled(self, index)
    }

    fn dns_rule_uuid(&self, index: usize) -> Option<String> {
        self.dns.dns_rule_uuids.get(index).cloned()
    }

    fn rule_disabled(&self, index: usize) -> bool {
        Engine::rule_disabled(self, index)
    }

    fn route_rule_uuid(&self, index: usize) -> Option<String> {
        self.route.rule_uuid(index).map(str::to_string)
    }

    fn toggle_rule_status(&self, uuid: &str) -> bool {
        Engine::toggle_rule_status(self, uuid)
    }

    fn with_host_environment(&self, target: &Target) -> Target {
        Engine::with_host_environment(self, target)
    }

    fn rule_matches(&self, rule: &option::Rule, target: &Target) -> bool {
        Engine::rule_matches(self, rule, target)
    }

    fn is_pass_outbound(&self, tag: &str) -> bool {
        Engine::is_pass_outbound(self, tag)
    }

    fn rule_set_loaded(&self, tag: &str) -> bool {
        self.route.rule_set_loaded(tag)
    }

    fn rule_set_rule_count(&self, tag: &str) -> usize {
        self.route.rule_set_rule_count(tag)
    }

    fn rule_set_last_updated(&self, tag: &str) -> Option<SystemTime> {
        self.route.rule_set_last_updated(tag)
    }

    fn refresh_rule_set<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.refresh_rule_set(tag).await
        })
    }

    fn reload_geo_db(&self) {
        self.route.reload_geo_db();
    }

    fn geo_db_status(&self) -> (bool, bool) {
        self.route.geo_db_status()
    }

    fn dns_clear_cache_state(&self) {
        self.dns.dns_state.clear_cache();
    }

    fn dns_flush_fakeip(&self) {
        self.dns.dns_state.flush_fakeip();
    }

    fn dns_restore_fakeip(&self, map: HashMap<String, String>, next4: u32, next6: u128) -> usize {
        self.dns.dns_state.restore_fakeip(map, next4, next6)
    }

    fn resolved_link_interface_name(&self, if_index: i32) -> Option<String> {
        self.dns
            .resolved_links
            .links
            .lock()
            .unwrap()
            .get(&if_index)
            .map(|link| link.interface_name.clone())
    }

    fn resolved_set_link_dns(&self, if_index: i32, name: String, dns: Vec<(i32, Vec<u8>)>) {
        let mut guard = self.dns.resolved_links.links.lock().unwrap();
        let link = guard.entry(if_index).or_default();
        link.interface_name = name;
        link.dns = dns;
    }

    fn resolved_set_link_dns_ex(
        &self,
        if_index: i32,
        name: String,
        dns_ex: Vec<(i32, Vec<u8>, u16, String)>,
    ) {
        let mut guard = self.dns.resolved_links.links.lock().unwrap();
        let link = guard.entry(if_index).or_default();
        link.interface_name = name;
        link.dns_ex = dns_ex;
    }

    fn resolved_set_link_domains(&self, if_index: i32, name: String, domains: Vec<(String, bool)>) {
        let mut guard = self.dns.resolved_links.links.lock().unwrap();
        let link = guard.entry(if_index).or_default();
        link.interface_name = name;
        link.domains = domains;
    }

    fn resolved_set_link_default_route(&self, if_index: i32, name: String, enabled: bool) {
        {
            let mut guard = self.dns.resolved_links.links.lock().unwrap();
            let link = guard.entry(if_index).or_default();
            link.interface_name = name;
            link.default_route = enabled;
        }
        let mut sequence = self
            .dns
            .resolved_links
            .default_route_sequence
            .lock()
            .unwrap();
        sequence.retain(|it| *it != if_index);
        if enabled {
            sequence.push(if_index);
        }
    }

    fn resolved_set_link_dns_over_tls(&self, if_index: i32, name: String, enabled: bool) {
        let mut guard = self.dns.resolved_links.links.lock().unwrap();
        let link = guard.entry(if_index).or_default();
        link.interface_name = name;
        link.dns_over_tls = enabled;
    }

    fn resolved_revert_link(&self, if_index: i32) {
        self.dns
            .resolved_links
            .links
            .lock()
            .unwrap()
            .remove(&if_index);
        self.dns
            .resolved_links
            .default_route_sequence
            .lock()
            .unwrap()
            .retain(|it| *it != if_index);
    }

    fn next_connection_seq(&self) -> u64 {
        self.tunnel.next_connection_seq()
    }

    fn insert_connection(&self, info: Arc<tunnel::ConnectionInfo>) {
        self.tunnel.insert_connection(info);
    }

    fn finish_connection(
        &self,
        info: &Arc<tunnel::ConnectionInfo>,
        limit: usize,
        ttl: Option<Duration>,
        now_ms: u64,
    ) {
        self.tunnel.finish_connection(info, limit, ttl, now_ms);
    }

    fn traffic_totals(&self) -> (u64, u64) {
        self.tunnel.traffic_totals()
    }

    fn traffic_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        self.tunnel.traffic_counters()
    }

    fn connection_count(&self) -> usize {
        self.tunnel.connection_count()
    }

    fn connections_snapshot(&self) -> Vec<Arc<tunnel::ConnectionInfo>> {
        self.tunnel.connections_snapshot()
    }

    fn recent_connections_snapshot(&self) -> Vec<Arc<tunnel::ConnectionInfo>> {
        self.tunnel.recent_connections_snapshot()
    }

    fn close_connection(&self, id: &str) -> bool {
        self.tunnel.close_connection(id)
    }

    fn close_all_connections(&self) {
        self.tunnel.close_all_connections();
    }

    fn reset_network(&self) {
        Engine::reset_network(self);
    }

    fn stat_counter(&self, name: &str) -> Arc<AtomicU64> {
        self.tunnel.stat_counter(name)
    }

    fn stat_counter_existing(&self, name: &str) -> Option<Arc<AtomicU64>> {
        self.tunnel.stat_counter_existing(name)
    }

    fn stats_counters_snapshot(&self) -> Vec<(String, Arc<AtomicU64>)> {
        self.tunnel.stats_counters_snapshot()
    }

    fn dial<'a>(
        &'a self,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dial(target).await
        })
    }

    fn dial_detour<'a>(
        &'a self,
        detour: Option<&'a str>,
        target: &'a Target,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        <Engine as adapter::DialContext>::dial_detour(self, detour, target)
    }

    fn dial_context(&self) -> Arc<dyn adapter::DialContext> {
        let engine = self
            .arc_self()
            .expect("service host used after engine dropped");
        engine as Arc<dyn adapter::DialContext>
    }

    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dial_leaf(tag, target, depth).await
        })
    }

    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.listen_packet_leaf(tag, dst, inbound, depth).await
        })
    }

    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError> {
        Engine::resolve_group_network(self, tag, depth, network)
    }

    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .resolve_domain(host, server, strategy, inbound, tcp)
                .await
        })
    }

    fn dns_exchange<'a>(
        &'a self,
        query: &'a dns::Message,
        inbound: &'a str,
    ) -> adapter::BoxFuture<'a, Result<dns::Message, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dns_exchange(query, inbound).await
        })
    }

    fn dns_exchange_ctx<'a>(
        &'a self,
        query: &'a dns::Message,
        ctx: &'a dns::QueryCtx<'a>,
    ) -> adapter::BoxFuture<'a, Result<dns::Message, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.dns_exchange_ctx(query, ctx).await
        })
    }

    fn resolve_http_client(
        &self,
        reference: &Option<option::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError> {
        Engine::resolve_http_client(self, reference, download_detour)
    }

    fn resolve_http_client_direct(
        &self,
        reference: &Option<option::HttpClientRef>,
    ) -> Result<http_client::HttpTransport, CoreError> {
        Engine::resolve_http_client_direct(self, reference)
    }

    fn http_get<'a>(
        &'a self,
        url: &'a str,
        user_agent: Option<&'a str>,
        etag: &'a str,
        transport: &'a http_client::HttpTransport,
    ) -> adapter::BoxFuture<'a, Result<http_client::HttpResponse, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.http_get(url, user_agent, etag, transport).await
        })
    }

    fn http_post_json<'a>(
        &'a self,
        url: &'a str,
        transport: &'a http_client::HttpTransport,
        body: &'a [u8],
    ) -> adapter::BoxFuture<'a, Result<http_client::HttpResponse, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine.http_post_json(url, transport, body).await
        })
    }

    fn http_request_raw<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        transport: &'a http_client::HttpTransport,
        headers: &'a [(String, String)],
        body: Option<Vec<u8>>,
    ) -> adapter::BoxFuture<'a, Result<http_client::HttpResponse, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            engine
                .http_request_raw(method, url, transport, headers, body)
                .await
        })
    }

    fn tailscale_node<'a>(
        &'a self,
        tag: &'a str,
    ) -> adapter::BoxFuture<'a, Result<Arc<dyn adapter::TailscaleServiceNode>, CoreError>> {
        Box::pin(async move {
            let engine = self.arc_self()?;
            let node = engine.tailscale_node(tag).await?;
            Ok(Arc::new(TailscaleServiceNodeAdapter(node))
                as Arc<dyn adapter::TailscaleServiceNode>)
        })
    }

    fn accept_service_tls<'a>(
        &'a self,
        stream: BoxStream,
        tls: &'a Option<common::InboundTlsConfig>,
        alpn: Vec<String>,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let alpn_refs: Vec<&str> = alpn.iter().map(String::as_str).collect();
            proto::inbound::server::accept_tls_optional(
                stream,
                tls.as_ref().map(|t| &t.inner),
                &alpn_refs,
            )
            .await
        })
    }
}
