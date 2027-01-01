// Hub method dispatch: every former `sbffi_*` function is a
// method here (the mapping table is in ffi/README.md), plus
// the hub-native `core.hello`, `events.watch`/`unwatch` and
// `tun.adoptFd`. This is the single implementation entry:
// the deprecated C shim in shim.rs builds the same params
// and calls `dispatch`, so there is no second implementation
// to drift.
//
// Result shapes: a method whose C form returned a JSON/text
// string through an out-parameter returns that exact string
// as the result (payloads are byte-identical to the shim's;
// hosts parse it as before). Handle-creating methods return
// `{"service": <id>}` / `{"task": <id>}`; boolean outs return
// `{"value": <bool>}`; void methods return `{}`.

#[allow(unused_imports)]
use super::*;
use crate::hub::{
    acquire_handle, acquire_handle_ptr, emit_event, platform_host, register_handle_with_id,
    reserve_handle_id, retire_handle, retire_handle_ptr, CallCtx, HandleKind, HubError, HubResult,
    EVENT_TOPICS, MAX_BATCH, MAX_DISPATCH_THREADS, MAX_INFLIGHT, MAX_MESSAGE,
    MAX_NOTIFICATION_DISPATCH, MAX_SESSIONS,
};

mod config;
mod diagnostics;
mod events;
mod finish;
mod params;
mod processing;
mod remote;
mod service;
mod state;
mod tun;
mod ui_nodes;
mod ui_tasks;

use events::events_watch;
#[allow(unused_imports)]
use finish::{
    finish_bool, finish_code, finish_error, finish_generation, finish_service_create,
    finish_started_at, finish_string, finish_task_reserved, finish_void, take_out_string,
};
pub(crate) use params::base64_encode;
#[allow(unused_imports)]
use params::{
    base64_decode, close_task, p_bool_i32, p_bytes, p_cstring, p_cstring_or_empty, p_i32,
    p_opt_u64, resolve_handle, resolve_task,
};
use params::{destroy_task, validate_params};
use processing::set_script_notification_handler;
use service::destroy_service;
#[allow(unused_imports)]
use service::{create_callbacks, resolve_service};
use tun::{tun_adopt_fd, tun_release_fd};

/// Methods advertised by `core.hello` (and used by the
/// smoke tests). `dispatch` additionally accepts the
/// removed-processing stubs in
/// `UNADVERTISED_REMOVED_METHODS` so the deprecated C shim
/// keeps linking and old hosts get the explicit REMOVED /
/// inert behaviour instead of `method_not_found`; they are
/// not advertised because the MitM/http_rewrite/scripts/
/// modules extension was removed (2026-12-20) and no client
/// consumes them. `ui.removeRetiredCaptureOptions` stays
/// advertised: it is a working config-migration transform,
/// not a stub.
pub(crate) const METHODS: &[&str] = &[
    "config.check",
    "config.format",
    "config.hasTunInbound",
    "core.abiVersion",
    "core.freeString",
    "core.hello",
    "core.unimplemented",
    "core.version",
    "events.unwatch",
    "events.watch",
    "httpTask.close",
    "httpTask.create",
    "httpTask.destroy",
    "httpTask.profileGet",
    "remote.clear_logs",
    "remote.close_all_connections",
    "remote.close_connection",
    "remote.connect",
    "remote.disconnect",
    "remote.select",
    "remote.set_mode",
    "remote.snapshot",
    "remote.urltest",
    "ruleSetUpdateTask.close",
    "ruleSetUpdateTask.destroy",
    "ruleSetUpdateTask.join",
    "ruleSetUpdateTask.run",
    "service.clashMode",
    "service.clearLogs",
    "service.clearMemoryCaches",
    "service.closeConnection",
    "service.closeConnections",
    "service.connections",
    "service.create",
    "service.destroy",
    "service.fetchRouted",
    "service.fetchViaOutbound",
    "service.groups",
    "service.logs",
    "service.memoryStats",
    "service.outbounds",
    "service.providerHealthCheck",
    "service.providers",
    "service.refreshPlatformState",
    "service.refreshProvider",
    "service.refreshRuleSet",
    "service.reload",
    "service.resetNetwork",
    "service.ruleSets",
    "service.selectOutbound",
    "service.sendNotification",
    "service.setClashMode",
    "service.setVpnLifecycle",
    "service.setWorkingDirectory",
    "service.start",
    "service.startedAt",
    "service.status",
    "service.stop",
    "service.stunTest",
    "service.tailscaleStatus",
    "service.trimMemory",
    "service.updateDefaultInterface",
    "service.updateHostEnvironment",
    "service.urlTest",
    "service.writeLog",
    "tun.adoptFd",
    "tun.releaseFd",
    "ui.addConfigNodes",
    "ui.applyProviderSubscription",
    "ui.applySubscriptionNodes",
    "ui.clearDnsCache",
    "ui.dnsCache",
    "ui.decodeProfileContent",
    "ui.defaultConfig",
    "ui.listConfigProviders",
    "ui.listDnsTransports",
    "ui.listProviders",
    "ui.parseNodes",
    "ui.preserveConfigNodes",
    "ui.probeEndpoint",
    "ui.queryDns",
    "ui.readLanProxyListeners",
    "ui.removeConfigNodes",
    "ui.removeProviderSubscription",
    "ui.removeRetiredCaptureOptions",
    "ui.retainSubscriptionNodes",
    "ui.ruleSetUpdateTaskCreate",
    "ui.serviceWarpTaskCreate",
    "ui.setConfigNode",
    "ui.setLanProxyEnabled",
    "ui.testRouteMatch",
    "ui.updateProvider",
    "warpTask.close",
    "warpTask.create",
    "warpTask.destroy",
    "warpTask.register",
    "warpTask.registerWireGuard",
];

/// Removed-processing methods `dispatch` still accepts but
/// `core.hello` no longer advertises (see `METHODS`).
/// REMOVED-error stubs: config.describeModule,
/// config.modulePanels, service.mitmGenerateCa,
/// service.runScriptTask, ui.describeProfileModule,
/// ui.describeProfileModulePanels, ui.generateCaptureCa.
/// Inert no-ops: service.notifyScriptEvent,
/// service.setMitmCa, service.setProcessingDirectory,
/// ui.setScriptNotificationHandler, ui.stopCapture.
/// Inactive status shape: service.processingStatus,
/// ui.readCaptureStatus. Constant answers:
/// config.modules (`[]`), config.needsMitmCa (`false`).
#[cfg(test)]
pub(crate) const UNADVERTISED_REMOVED_METHODS: &[&str] = &[
    "config.describeModule",
    "config.modulePanels",
    "config.modules",
    "config.needsMitmCa",
    "service.mitmGenerateCa",
    "service.notifyScriptEvent",
    "service.processingStatus",
    "service.runScriptTask",
    "service.setMitmCa",
    "service.setProcessingDirectory",
    "ui.describeProfileModule",
    "ui.describeProfileModulePanels",
    "ui.generateCaptureCa",
    "ui.readCaptureStatus",
    "ui.setScriptNotificationHandler",
    "ui.stopCapture",
];

/// The single dispatch entry for hub sessions, the C shim,
/// and internal callers (status ticker). It never panics
/// across its boundary: a panic in a method becomes an
/// `internal` HubError (legacy SBFFI_ERROR for the shim)
/// instead of killing the request thread with no response,
/// unwinding into C, or leaking the session in-flight slot.
/// State a panicking method may have left behind stays
/// owned by the registries (handles retire/free exactly
/// once); at worst a created handle leaks, never dangles.
pub(crate) fn dispatch(method: &str, params: &Value, ctx: &CallCtx) -> HubResult {
    install_crash_hook();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch_inner(method, params, ctx)
    })) {
        Ok(result) => result,
        Err(payload) => Err(HubError::internal_panic(method, &*payload)),
    }
}

fn dispatch_inner(method: &str, params: &Value, ctx: &CallCtx) -> HubResult {
    if !params.is_object() && !params.is_null() {
        return Err(HubError::invalid_params("params must be an object"));
    }
    let empty = json!({});
    let params = if params.is_null() { &empty } else { params };
    validate_params(method, params)?;
    match method {
        "core.hello" => config::core_hello(params, ctx),
        "events.watch" => events_watch(params, ctx, true),
        "events.unwatch" => events_watch(params, ctx, false),
        "tun.adoptFd" => tun_adopt_fd(params, ctx),
        "tun.releaseFd" => tun_release_fd(params),
        "config.check" => config::config_check(params, ctx),
        "config.describeModule" => config::config_describe_module(params, ctx),
        "config.format" => config::config_format(params, ctx),
        "config.hasTunInbound" => config::config_has_tun_inbound(params, ctx),
        "config.modulePanels" => config::config_module_panels(params, ctx),
        "config.modules" => config::config_modules(params, ctx),
        "config.needsMitmCa" => config::config_needs_mitm_ca(params, ctx),
        "core.abiVersion" => config::core_abi_version(params, ctx),
        "core.freeString" => config::core_free_string(params, ctx),
        "core.unimplemented" => config::core_unimplemented(params, ctx),
        "core.version" => config::core_version(params, ctx),
        "httpTask.close" => ui_tasks::http_task_close(params, ctx),
        "httpTask.create" => ui_tasks::http_task_create(params, ctx),
        "httpTask.destroy" => destroy_task(params, ctx, HandleKind::HttpTask),
        "httpTask.profileGet" => ui_tasks::http_task_profile_get(params, ctx),
        "remote.clear_logs" => remote::remote_clear_logs(params, ctx),
        "remote.close_all_connections" => remote::remote_close_all_connections(params, ctx),
        "remote.close_connection" => remote::remote_close_connection(params, ctx),
        "remote.connect" => remote::remote_connect(params, ctx),
        "remote.disconnect" => remote::remote_disconnect(params, ctx),
        "remote.select" => remote::remote_select(params, ctx),
        "remote.set_mode" => remote::remote_set_mode(params, ctx),
        "remote.snapshot" => remote::remote_snapshot(params, ctx),
        "remote.urltest" => remote::remote_urltest(params, ctx),
        "ruleSetUpdateTask.close" => diagnostics::rule_set_update_task_close(params, ctx),
        "ruleSetUpdateTask.destroy" => destroy_task(params, ctx, HandleKind::RuleSetUpdateTask),
        "ruleSetUpdateTask.join" => diagnostics::rule_set_update_task_join(params, ctx),
        "ruleSetUpdateTask.run" => diagnostics::rule_set_update_task_run(params, ctx),
        "service.clashMode" => service::service_clash_mode(params, ctx),
        "service.clearLogs" => service::service_clear_logs(params, ctx),
        "service.clearMemoryCaches" => state::service_clear_memory_caches(params, ctx),
        "service.closeConnection" => state::service_close_connection(params, ctx),
        "service.closeConnections" => state::service_close_connections(params, ctx),
        "service.connections" => state::service_connections(params, ctx),
        "service.create" => service::service_create(params, ctx),
        "service.destroy" => destroy_service(params, ctx),
        "service.groups" => service::service_groups(params, ctx),
        "service.logs" => service::service_logs(params, ctx),
        "service.memoryStats" => state::service_memory_stats(params, ctx),
        "service.mitmGenerateCa" => processing::service_mitm_generate_ca(params, ctx),
        "service.notifyScriptEvent" => processing::service_notify_script_event(params, ctx),
        "service.outbounds" => state::service_outbounds(params, ctx),
        "service.processingStatus" => processing::service_processing_status(params, ctx),
        "service.providerHealthCheck" => state::service_provider_health_check(params, ctx),
        "service.providers" => state::service_providers(params, ctx),
        "service.refreshPlatformState" => service::service_refresh_platform_state(params, ctx),
        "service.refreshProvider" => state::service_refresh_provider(params, ctx),
        "service.refreshRuleSet" => state::service_refresh_rule_set(params, ctx),
        "service.reload" => service::service_reload(params, ctx),
        "service.resetNetwork" => service::service_reset_network(params, ctx),
        "service.ruleSets" => state::service_rule_sets(params, ctx),
        "service.runScriptTask" => processing::service_run_script_task(params, ctx),
        "service.selectOutbound" => service::service_select_outbound(params, ctx),
        "service.sendNotification" => service::service_send_notification(params, ctx),
        "service.setClashMode" => service::service_set_clash_mode(params, ctx),
        "service.setMitmCa" => processing::service_set_mitm_ca(params, ctx),
        "service.setProcessingDirectory" => {
            processing::service_set_processing_directory(params, ctx)
        }
        "service.setVpnLifecycle" => service::service_set_vpn_lifecycle(params, ctx),
        "service.setWorkingDirectory" => service::service_set_working_directory(params, ctx),
        "service.start" => service::service_start(params, ctx),
        "service.startedAt" => service::service_started_at(params, ctx),
        "service.status" => state::service_status(params, ctx),
        "service.stop" => service::service_stop(params, ctx),
        "service.stunTest" => service::service_stun_test(params, ctx),
        "service.tailscaleStatus" => state::service_tailscale_status(params, ctx),
        "service.trimMemory" => state::service_trim_memory(params, ctx),
        "service.updateDefaultInterface" => service::service_update_default_interface(params, ctx),
        "service.updateHostEnvironment" => service::service_update_host_environment(params, ctx),
        "service.fetchRouted" => service::service_fetch_routed(params, ctx),
        "service.fetchViaOutbound" => service::service_fetch_via_outbound(params, ctx),
        "service.urlTest" => service::service_url_test(params, ctx),
        "service.writeLog" => service::service_write_log(params, ctx),
        "ui.addConfigNodes" => ui_nodes::ui_add_config_nodes(params, ctx),
        "ui.applyProviderSubscription" => ui_nodes::ui_apply_provider_subscription(params, ctx),
        "ui.applySubscriptionNodes" => ui_nodes::ui_apply_subscription_nodes(params, ctx),
        "ui.dnsCache" => diagnostics::ui_dns_cache(params, ctx),
        "ui.clearDnsCache" => diagnostics::ui_clear_dns_cache(params, ctx),
        "ui.decodeProfileContent" => ui_tasks::ui_decode_profile_content(params, ctx),
        "ui.defaultConfig" => ui_nodes::ui_default_config(params, ctx),
        "ui.describeProfileModule" => processing::ui_describe_profile_module(params, ctx),
        "ui.describeProfileModulePanels" => {
            processing::ui_describe_profile_module_panels(params, ctx)
        }
        "ui.generateCaptureCa" => processing::ui_generate_capture_ca(params, ctx),
        "ui.listConfigProviders" => ui_nodes::ui_list_config_providers(params, ctx),
        "ui.listDnsTransports" => diagnostics::ui_list_dns_transports(params, ctx),
        "ui.listProviders" => diagnostics::ui_list_providers(params, ctx),
        "ui.parseNodes" => ui_nodes::ui_parse_nodes(params, ctx),
        "ui.preserveConfigNodes" => ui_nodes::ui_preserve_config_nodes(params, ctx),
        "ui.probeEndpoint" => diagnostics::ui_probe_endpoint(params, ctx),
        "ui.queryDns" => diagnostics::ui_query_dns(params, ctx),
        "ui.readCaptureStatus" => processing::ui_read_capture_status(params, ctx),
        "ui.readLanProxyListeners" => ui_tasks::ui_read_lan_proxy_listeners(params, ctx),
        "ui.removeConfigNodes" => ui_nodes::ui_remove_config_nodes(params, ctx),
        "ui.removeProviderSubscription" => ui_nodes::ui_remove_provider_subscription(params, ctx),
        "ui.removeRetiredCaptureOptions" => {
            processing::ui_remove_retired_capture_options(params, ctx)
        }
        "ui.retainSubscriptionNodes" => ui_nodes::ui_retain_subscription_nodes(params, ctx),
        "ui.ruleSetUpdateTaskCreate" => diagnostics::ui_rule_set_update_task_create(params, ctx),
        "ui.serviceWarpTaskCreate" => diagnostics::ui_service_warp_task_create(params, ctx),
        "ui.setConfigNode" => ui_nodes::ui_set_config_node(params, ctx),
        "ui.setLanProxyEnabled" => ui_tasks::ui_set_lan_proxy_enabled(params, ctx),
        "ui.setScriptNotificationHandler" => set_script_notification_handler(params, ctx),
        "ui.stopCapture" => processing::ui_stop_capture(params, ctx),
        "ui.testRouteMatch" => diagnostics::ui_test_route_match(params, ctx),
        "ui.updateProvider" => diagnostics::ui_update_provider(params, ctx),
        "warpTask.close" => ui_tasks::warp_task_close(params, ctx),
        "warpTask.create" => ui_tasks::warp_task_create(params, ctx),
        "warpTask.destroy" => destroy_task(params, ctx, HandleKind::WarpTask),
        "warpTask.register" => ui_tasks::warp_task_register(params, ctx),
        "warpTask.registerWireGuard" => ui_tasks::warp_task_register_wire_guard(params, ctx),
        _ => Err(HubError::new(
            "method_not_found",
            format!("unknown method: {method}"),
            SBFFI_INVALID,
        )),
    }
}
