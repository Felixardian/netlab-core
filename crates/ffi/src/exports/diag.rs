// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

// ---- SBR CommandServer ui_* runtime diagnostics (batch 3) ----
//
// libbox equivalents: ListUIProviders, UpdateUIProvider,
// NewUIRuleSetUpdateTask, NewUIWARPRegistrationTask (routed),
// ListUIDNSTransports, ClearUIDNSCache, QueryUIDNS,
// TestUIRouteMatch, ProbeUIEndpoint
// (experimental/libbox/ui_providers.go, ui_rule_set.go,
// ui_warp.go, ui_dns_lookup.go, ui_route_match.go,
// ui_endpoint_probe.go). All require a started service, as Go
// ("local service is not running").

/// Clone engine + runtime handle without holding the service
/// lock across a blocking diagnostic.
pub(crate) fn with_running_engine(
    service: *mut SbService,
    err_out: *mut *mut c_char,
    out: *mut *mut c_char,
    body: impl FnOnce(Arc<Engine>, tokio::runtime::Handle) -> Result<Option<String>, String>,
) -> i32 {
    guard(err_out, || {
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let (engine, handle, _op_guard) = {
            let mut inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.started_at.is_none() {
                return fail(err_out, SBFFI_ERROR, "local service is not running");
            }
            // Register before dropping the service lock: stop
            // closes this gate and drains it, so the body
            // below never runs against a torn-down
            // runtime/engine (E6).
            let Some(op_guard) = inner.running_ops.try_acquire() else {
                return fail(err_out, SBFFI_ERROR, "local service is stopping");
            };
            let engine = match inner.ensure_engine() {
                Ok(engine) => engine,
                Err(message) => return fail(err_out, SBFFI_ERROR, message),
            };
            let Some(runtime) = inner.runtime.as_ref() else {
                return fail(err_out, SBFFI_ERROR, "local service is not running");
            };
            (engine, runtime.handle().clone(), op_guard)
        };
        match body(engine, handle) {
            Ok(Some(text)) => {
                write_out(out, &text);
                SBFFI_OK
            }
            Ok(None) => SBFFI_OK,
            Err(message) => fail(err_out, SBFFI_ERROR, message),
        }
    })
}

/// STUN test JSON (hub-native `service.stunTest`; official
/// `common/stun` Run, also `tools stun`): binding request
/// through the named outbound's packet conn (empty tag =
/// default outbound), then RFC 5780 NAT mapping/filtering
/// detection when the server returns OTHER-ADDRESS. Empty
/// `server` selects the api layer's default
/// (`stun.voipgate.com:3478`); a bare host takes port 3478.
/// Blocking like `service.urlTest`: the call returns only
/// the final result (progress phases are not streamed), and
/// every failure (unknown outbound, socket, timeout, STUN
/// error response) is an explicit error, never a partial
/// success shape. Requires a running service.
pub(crate) unsafe fn impl_stun_test(
    service: *mut SbService,
    server: *const c_char,
    outbound: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let (server, outbound) = match (cstr_to_string(server), cstr_to_string(outbound)) {
        (Ok(server), Ok(outbound)) => (server, outbound),
        (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
    };
    // Echo the effective server; the api layer applies the
    // same default when the field is empty.
    let effective_server = if server.is_empty() {
        "stun.voipgate.com:3478".to_string()
    } else {
        server.clone()
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        let result = handle.block_on(engine.stun_test(&server, &outbound, &mut |_, _, _| {}))?;
        Ok(Some(
            json!({
                "server": effective_server,
                "outbound": outbound,
                "external_addr": result.external_addr,
                "latency_ms": result.latency_ms,
                "nat_mapping": result.nat_mapping,
                "nat_mapping_name": stun_nat_mapping_name(result.nat_mapping),
                "nat_filtering": result.nat_filtering,
                "nat_filtering_name": stun_nat_filtering_name(result.nat_filtering),
                "nat_type_supported": result.nat_type_supported,
            })
            .to_string(),
        ))
    })
}

/// `common/stun` NATMapping.String (2/3/4; 0 = not
/// detected, 1 reserved).
fn stun_nat_mapping_name(value: i32) -> &'static str {
    match value {
        2 => "Endpoint Independent",
        3 => "Address Dependent",
        4 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

/// `common/stun` NATFiltering.String (1/2/3; 0 = not
/// detected).
fn stun_nat_filtering_name(value: i32) -> &'static str {
    match value {
        1 => "Endpoint Independent",
        2 => "Address Dependent",
        3 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

/// libbox `ListUIProviders`: out JSON
/// `{"providers":[{tag,type,nodeCount,nodes:[{tag,type}],
/// updatedAt,canUpdate,upload?,download?,total?,expire?,
/// hasSubscriptionInfo?}]}` (updatedAt is Unix milliseconds).
pub(crate) unsafe fn impl_service_ui_list_providers(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, out, |engine, _handle| {
        let types: HashMap<String, String> = engine
            .outbounds_info()
            .into_iter()
            .map(|info| (info.tag, info.outbound_type))
            .collect();
        let providers: Vec<Value> = engine
            .providers_info()
            .iter()
            .map(|provider| {
                let nodes: Vec<Value> = provider
                    .nodes
                    .iter()
                    .map(|tag| {
                        json!({
                            "tag": tag,
                            "type": types.get(tag).cloned().unwrap_or_default(),
                        })
                    })
                    .collect();
                let mut entry = json!({
                    "tag": provider.tag,
                    "type": provider.provider_type,
                    "nodeCount": provider.nodes.len(),
                    "nodes": nodes,
                    "updatedAt": provider.updated_at_unix.map(|secs| secs * 1000).unwrap_or(0),
                    "canUpdate": provider.provider_type == "remote",
                });
                if let Some(info) = provider.subscription {
                    entry["upload"] = json!(info.upload);
                    entry["download"] = json!(info.download);
                    entry["total"] = json!(info.total);
                    entry["expire"] = json!(info.expire);
                    entry["hasSubscriptionInfo"] = json!(true);
                }
                entry
            })
            .collect();
        Ok(Some(json!({ "providers": providers }).to_string()))
    })
}

/// libbox `UpdateUIProvider` (remote providers only, as Go's
/// ProviderUpdater check).
pub(crate) unsafe fn impl_service_ui_update_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        let provider = engine
            .providers_info()
            .into_iter()
            .find(|provider| provider.tag == tag)
            .ok_or_else(|| format!("provider not found: {tag}"))?;
        if provider.provider_type != "remote" {
            return Err(format!("provider does not support manual update: {tag}"));
        }
        handle
            .block_on(engine.refresh_provider(&tag))
            .map(|_| None)
            .map_err(|error| error.to_string())
    })
}

/// Opaque rule-set update task (libbox `UIRuleSetUpdateTask`):
/// the update starts on create (Go), `run` waits and reports the
/// error once, `close` cancels if it has not started fetching,
/// `join` waits without consuming the result.
pub struct SbRuleSetUpdateTask {
    pub(crate) state: Arc<Mutex<RuleSetTaskState>>,
    pub(crate) used: std::sync::atomic::AtomicBool,
}

pub(crate) struct RuleSetTaskState {
    pub(crate) cancelled: bool,
    pub(crate) done: bool,
    pub(crate) error: Option<String>,
    pub(crate) handle: Option<std::thread::JoinHandle<()>>,
}

/// libbox `NewUIRuleSetUpdateTask`.
pub(crate) unsafe fn impl_service_ui_rule_set_update_task_create(
    service: *mut SbService,
    tag: *const c_char,
    out_task: *mut *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    if out_task.is_null() {
        return fail(err_out, SBFFI_INVALID, "null out_task argument");
    }
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, runtime| {
        let set = engine
            .rule_sets_info()
            .into_iter()
            .find(|set| set.tag == tag)
            .ok_or_else(|| "rule set no longer exists".to_string())?;
        if set.rule_set_type != "remote" {
            return Err("only remote rule sets can be updated".to_string());
        }
        let state = Arc::new(Mutex::new(RuleSetTaskState {
            cancelled: false,
            done: false,
            error: None,
            handle: None,
        }));
        let worker_state = state.clone();
        let handle = std::thread::spawn(move || {
            let cancelled = worker_state.lock().unwrap().cancelled;
            let error = if cancelled {
                Some("context canceled".to_string())
            } else {
                runtime
                    .block_on(engine.refresh_rule_set(&tag))
                    .err()
                    .map(|error| error.to_string())
            };
            let mut locked = worker_state.lock().unwrap();
            if locked.cancelled && error.is_none() {
                locked.error = Some("context canceled".to_string());
            } else {
                locked.error = error;
            }
            locked.done = true;
        });
        state.lock().unwrap().handle = Some(handle);
        let task = Box::new(SbRuleSetUpdateTask {
            state,
            used: std::sync::atomic::AtomicBool::new(false),
        });
        // SAFETY: out_task is a valid SbRuleSetUpdateTask**.
        unsafe { *out_task = Box::into_raw(task) };
        Ok(None)
    })
}

pub(crate) fn rule_set_task_ref<'a>(
    task: *mut SbRuleSetUpdateTask,
) -> Result<&'a SbRuleSetUpdateTask, String> {
    if task.is_null() {
        return Err("null rule set update task handle".to_string());
    }
    // SAFETY: handle from create, not yet destroyed.
    Ok(unsafe { &*task })
}

pub(crate) fn rule_set_task_join(task: &SbRuleSetUpdateTask) {
    let handle = task.state.lock().unwrap().handle.take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

/// libbox `UIRuleSetUpdateTask.Run`: wait, report error once.
pub(crate) unsafe fn impl_ui_rule_set_update_task_run(
    task: *mut SbRuleSetUpdateTask,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let task = match rule_set_task_ref(task) {
            Ok(task) => task,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        if task.used.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return fail(
                err_out,
                SBFFI_ERROR,
                "rule set update task has already been used",
            );
        }
        rule_set_task_join(task);
        match task.state.lock().unwrap().error.clone() {
            Some(error) => fail(err_out, SBFFI_ERROR, error),
            None => SBFFI_OK,
        }
    })
}

/// libbox `UIRuleSetUpdateTask.Close`: cancel. The fetch itself
/// is one blocking call in this kernel, so close after the fetch
/// started reports cancellation on completion instead of
/// aborting the socket (deviation from Go context cancel).
pub(crate) unsafe fn impl_ui_rule_set_update_task_close(task: *mut SbRuleSetUpdateTask) {
    if let Ok(task) = rule_set_task_ref(task) {
        task.state.lock().unwrap().cancelled = true;
    }
}

/// libbox `UIRuleSetUpdateTask.Join`.
pub(crate) unsafe fn impl_ui_rule_set_update_task_join(task: *mut SbRuleSetUpdateTask) {
    if let Ok(task) = rule_set_task_ref(task) {
        rule_set_task_join(task);
    }
}

pub(crate) unsafe fn impl_ui_rule_set_update_task_destroy(task: *mut SbRuleSetUpdateTask) {
    if !task.is_null() {
        // SAFETY: handle from create, destroyed once. Cancel
        // first (E21: destroy used to join without setting
        // cancelled, so a not-yet-started fetch still ran),
        // then join so the worker never outlives the handle.
        let task = unsafe { Box::from_raw(task) };
        task.state.lock().unwrap().cancelled = true;
        rule_set_task_join(&task);
        drop(task);
    }
}

/// libbox `CommandServer.NewUIWARPRegistrationTask`: routed
/// through the running service, never falls back to the device
/// network. Register/close/destroy via the sbffi_ui_warp_task_*
/// functions.
pub(crate) unsafe fn impl_service_ui_warp_task_create(
    service: *mut SbService,
    out_task: *mut *mut SbWarpTask,
    err_out: *mut *mut c_char,
) -> i32 {
    if out_task.is_null() {
        return fail(err_out, SBFFI_INVALID, "null out_task argument");
    }
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, runtime| {
        let transport = Arc::new(::service::ui_runtime::RoutedHttpTransport::new(
            engine.service_manager().clone(),
            runtime,
        ));
        let task = Box::new(SbWarpTask {
            task: Arc::new(::service::ui::WarpTask::with_transport(
                transport,
                ::service::ui::WARP_API,
            )),
        });
        // SAFETY: out_task is a valid SbWarpTask**.
        unsafe { *out_task = Box::into_raw(task) };
        Ok(None)
    })
}

/// libbox `ListUIDNSTransports`.
pub(crate) unsafe fn impl_service_ui_list_dns_transports(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, out, |engine, _handle| {
        Ok(Some(engine.ui_list_dns_transports()))
    })
}

/// libbox `ClearUIDNSCache` (kernel cache; host cache clear is
/// the platform callback).
pub(crate) unsafe fn impl_service_ui_clear_dns_cache(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, _handle| {
        engine.ui_clear_dns_cache();
        Ok(None)
    })
}

/// libbox `QueryUIDNS`: request JSON
/// `{domain,recordType?,server?,disableCache?}`.
pub(crate) unsafe fn impl_service_ui_query_dns(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_query_dns(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// libbox `TestUIRouteMatch`: request JSON
/// `{target,network?,port?,protocol?,inbound?,package?,
/// process?,resolveDns?}`.
pub(crate) unsafe fn impl_service_ui_test_route_match(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_test_route_match(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// libbox `ProbeUIEndpoint`: request JSON
/// `{target,mode?,port?,sni?,outbound?,insecure?,timeoutMs?}`.
pub(crate) unsafe fn impl_service_ui_probe_endpoint(
    service: *mut SbService,
    request: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let request = match cstr_to_string(request) {
        Ok(request) => request,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out, |engine, handle| {
        handle
            .block_on(engine.ui_probe_endpoint(&request))
            .map(Some)
            .map_err(|error| error.to_string())
    })
}

/// Explicit stub for libbox surface not ported yet: always fails
/// naming the feature, so hosts get an error instead of a silent
/// no-op (see ffi/README.md inventory).
pub(crate) unsafe fn impl_unimplemented(feature: *const c_char, err_out: *mut *mut c_char) -> i32 {
    let feature = cstr_to_string(feature).unwrap_or_else(|_| "<unknown>".to_string());
    fail(
        err_out,
        SBFFI_ERROR,
        format!("libbox feature not implemented in sing-box-rust ffi: {feature}"),
    )
}

#[cfg(test)]
mod running_op_tests {
    use super::*;
    use std::sync::mpsc;

    /// E6: stop must wait for an in-flight with_running_engine
    /// operation instead of tearing the runtime/engine down
    /// under it.
    #[test]
    fn stop_waits_for_running_engine_operation() {
        let config = CString::new(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: config/err valid for the call.
        let service = unsafe { impl_service_create(config.as_ptr(), std::ptr::null(), &mut err) };
        assert!(!service.is_null(), "service create failed");
        // SAFETY: service from create, err valid.
        assert_eq!(unsafe { impl_service_start(service, &mut err) }, SBFFI_OK);

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let service_addr = service as usize;
        let op = std::thread::spawn(move || {
            let mut err: *mut c_char = std::ptr::null_mut();
            with_running_engine(
                service_addr as *mut SbService,
                &mut err,
                std::ptr::null_mut(),
                |_engine, _handle| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(None)
                },
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("operation entered");

        let (stopped_tx, stopped_rx) = mpsc::channel::<()>();
        let stopper = std::thread::spawn(move || {
            let mut err: *mut c_char = std::ptr::null_mut();
            // SAFETY: service from create, err valid.
            let code = unsafe { impl_service_stop(service_addr as *mut SbService, &mut err) };
            stopped_tx.send(()).unwrap();
            code
        });
        assert!(
            stopped_rx.recv_timeout(Duration::from_millis(500)).is_err(),
            "stop returned while a with_running_engine operation was still running"
        );
        release_tx.send(()).unwrap();
        assert_eq!(op.join().unwrap(), SBFFI_OK);
        stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("stop completes after operation drains");
        assert_eq!(stopper.join().unwrap(), SBFFI_OK);
        // SAFETY: service from create, destroyed once.
        unsafe { impl_service_destroy(service) };
    }
}
