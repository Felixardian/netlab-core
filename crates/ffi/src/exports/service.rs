// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

/// Create a service from config JSON (libbox `NewCommandServer`
/// plus config). `callbacks` may be NULL (no platform). The
/// config is validated now; the engine starts on
/// `sbffi_service_start`. Test-only wrapper: dispatch
/// uses the with_code form for error mapping (E15).
#[cfg(test)]
pub(crate) unsafe fn impl_service_create(
    config: *const c_char,
    callbacks: *const SbPlatformCallbacks,
    err_out: *mut *mut c_char,
) -> *mut SbService {
    // SAFETY: same contract as impl_service_create_with_code.
    unsafe { impl_service_create_with_code(config, callbacks, err_out).0 }
}

/// Create plus the failure code, so hub dispatch maps the
/// error kind from the impl's actual code instead of
/// assuming SBFFI_ERROR for every create failure (E15).
pub(crate) unsafe fn impl_service_create_with_code(
    config: *const c_char,
    callbacks: *const SbPlatformCallbacks,
    err_out: *mut *mut c_char,
) -> (*mut SbService, i32) {
    let mut result: *mut SbService = std::ptr::null_mut();
    let code = guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        // Parse-only at create (a stored profile that fails
        // construction can still be opened/edited); the full
        // precheck runs at check/reload/start.
        let config = match ServiceConfig::parse(&config) {
            Ok(config) => config,
            Err(error) => return fail(err_out, SBFFI_ERROR, error),
        };
        let callbacks = if callbacks.is_null() {
            SbPlatformCallbacks::default()
        } else {
            // SAFETY: caller contract; struct is copied.
            unsafe { *callbacks }
        };
        result = Box::into_raw(Box::new(SbService {
            inner: Mutex::new(ServiceInner {
                config,
                callbacks,
                engine: None,
                engine_preview: false,
                runtime: None,
                tun_handles: HashMap::new(),
                listen_addrs: HashMap::new(),
                started_at: None,
                network_paused: false,
                host_environment: HostEnvironment::default(),
                working_directory: None,
                previous_cwd: None,
                globals_claimed: false,
                generation: 0,
                installed_protector: None,
                installed_storage_crypto: None,
                hub_handle: 0,
                event_sink: None,
                #[cfg(unix)]
                adopted_tun_fds: HashMap::new(),
                running_ops: RunningOps::new(),
                host_gate: None,
            }),
        }));
        SBFFI_OK
    });
    (result, code)
}

pub(crate) unsafe fn impl_service_start_with_generation(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> (i32, u64) {
    // Global lifecycle serialization (official
    // daemon.StartedService.lifecycleAccess, delegated by
    // experimental/libbox/command_server.go
    // StartOrReloadService/CloseService): a start issued
    // while another service's stop is still draining waits
    // for it instead of claiming the process globals
    // mid-teardown. Reload holds the same guard across its
    // stop+start, so it cannot self-deadlock; a reentrant
    // call from a host callback on the holding thread is
    // an explicit error, not a deadlock.
    let mut generation = 0;
    let code = guard(err_out, || {
        let _lifecycle = match crate::service::acquire_lifecycle("start", service) {
            Ok(guard) => guard,
            Err(message) => return fail(err_out, SBFFI_ERROR, message),
        };
        with_service(
            service,
            err_out,
            |inner| {
                inner.start(
                    ::platform::host::VpnStartIntent::capture(),
                    None,
                    &_lifecycle.cancel,
                )?;
                generation = inner.generation;
                Ok(None)
            },
            std::ptr::null_mut(),
        )
    });
    (code, generation)
}

#[cfg(test)]
pub(crate) unsafe fn impl_service_start(service: *mut SbService, err_out: *mut *mut c_char) -> i32 {
    // SAFETY: same contract, discard only the hub generation field.
    unsafe { impl_service_start_with_generation(service, err_out).0 }
}

/// libbox `CloseService`. Idempotent. Bounded-wait
/// timeouts during teardown surface as an error naming the
/// stages (E7): the service is stopped and the host gate
/// closed either way, but residual work may still exist.
pub(crate) unsafe fn impl_service_stop_with_generation(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> (i32, u64) {
    let mut generation = 0;
    let code = guard(err_out, || {
        let _lifecycle = match crate::service::acquire_lifecycle("stop", service) {
            Ok(guard) => guard,
            Err(message) => return fail(err_out, SBFFI_ERROR, message),
        };
        with_service(
            service,
            err_out,
            |inner| {
                let timeouts = inner.stop();
                if timeouts.is_empty() {
                    generation = inner.generation;
                    Ok(None)
                } else {
                    Err(format!(
                        "service stopped with incomplete teardown (timed out): {}",
                        timeouts.join("; ")
                    )
                    .into())
                }
            },
            std::ptr::null_mut(),
        )
    });
    (code, generation)
}

#[cfg(test)]
pub(crate) unsafe fn impl_service_stop(service: *mut SbService, err_out: *mut *mut c_char) -> i32 {
    // SAFETY: same contract, discard only the hub generation field.
    unsafe { impl_service_stop_with_generation(service, err_out).0 }
}

/// libbox `StartOrReloadService`: replace the config and restart
/// with the same platform callbacks. The new config is
/// prechecked (parse + construction) before the old instance
/// is stopped, so a bad config leaves the old instance
/// running untouched; only a start failure of an accepted
/// config (e.g. a port taken meanwhile) leaves the service
/// stopped with the new config stored.
pub(crate) unsafe fn impl_service_reload_with_generation(
    service: *mut SbService,
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> (i32, u64) {
    // The C ABI explicitly promises preflight with the old listener live.
    unsafe { impl_configured_start(service, config, err_out, true) }
}

/// reF1nd daemon/started_service.go StartOrReloadService serializes the
/// whole replacement. Check local rule sets before retiring a working
/// instance. Keep the hub's existing teardown order for other configs.
pub(crate) unsafe fn impl_configured_start(
    service: *mut SbService,
    config: *const c_char,
    err_out: *mut *mut c_char,
    preflight: bool,
) -> (i32, u64) {
    // Whole body inside guard: config conversion and parse used
    // to run outside it, so a panic there would unwind across
    // the C boundary.
    let mut generation = 0;
    let code = guard(err_out, || {
        // Capture before precheck and lifecycle lock contention.
        let intent = ::platform::host::VpnStartIntent::capture();
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let candidate = ServiceConfig::parse(&config);
        let check_now = preflight
            || candidate.as_ref().is_ok_and(|c| {
                c.prepared
                    .options()
                    .route
                    .rule_sets
                    .iter()
                    .any(|set| matches!(set.kind, common::RuleSetKind::Local { .. }))
            });
        let prepared = if check_now {
            match candidate.and_then(precheck_prepared) {
                Ok(validated) => Ok(validated),
                Err(error) => return fail(err_out, SBFFI_ERROR, error),
            }
        } else {
            candidate
        };
        // One guard across stop+start (see impl_service_start).
        let _lifecycle = match crate::service::acquire_lifecycle("reload", service) {
            Ok(guard) => guard,
            Err(message) => return fail(err_out, SBFFI_ERROR, message),
        };
        with_service(
            service,
            err_out,
            |inner| {
                // A first configured start must keep the host environment
                // and any adopted descriptors supplied before launch.
                let timeouts = if preflight || inner.started_at.is_some() || inner.engine_preview {
                    inner.stop_for_reload(Some(intent))
                } else {
                    Vec::new()
                };
                if !timeouts.is_empty() {
                    return Err(format!(
                        "reload aborted: incomplete teardown (timed out): {}",
                        timeouts.join("; ")
                    )
                    .into());
                }
                let config = if check_now {
                    prepared?
                } else {
                    precheck_prepared(prepared?)?
                };
                inner.start(intent, Some(config), &_lifecycle.cancel)?;
                generation = inner.generation;
                Ok(None)
            },
            std::ptr::null_mut(),
        )
    });
    (code, generation)
}

#[cfg(test)]
pub(crate) unsafe fn impl_service_reload(
    service: *mut SbService,
    config: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    // SAFETY: same contract, discard only the hub generation field.
    unsafe { impl_service_reload_with_generation(service, config, err_out).0 }
}

/// Consume a retired service exactly once. Incomplete teardown is an
/// error even though ownership is gone; callers must not retry this pointer.
pub(crate) unsafe fn destroy_retired_service(service: *mut SbService) -> Result<(), String> {
    if service.is_null() {
        return Ok(());
    }
    let _lifecycle = crate::service::acquire_lifecycle("destroy", service)?;
    // SAFETY: retirement drained every reference and assigned a sole owner.
    let service = unsafe { Box::from_raw(service) };
    let timeouts = service
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .stop();
    if timeouts.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "service destroyed with incomplete teardown (timed out): {}",
            timeouts.join("; ")
        ))
    }
}

#[cfg(test)]
pub(crate) unsafe fn impl_service_destroy(service: *mut SbService) {
    // SAFETY: unit tests own a single unregistered service.
    let _ = unsafe { destroy_retired_service(service) };
}

/// Unix seconds when the service started, 0 when stopped
/// (libbox `CommandClient.GetStartedAt`).
pub(crate) unsafe fn impl_service_started_at(
    service: *mut SbService,
    out_started_at: *mut i64,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            if !out_started_at.is_null() {
                // SAFETY: caller-provided out pointer.
                unsafe { *out_started_at = inner.started_at.unwrap_or(0) };
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.SelectOutbound`.
pub(crate) unsafe fn impl_select_outbound(
    service: *mut SbService,
    group: *const c_char,
    member: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let (group, member) = match (cstr_to_string(group), cstr_to_string(member)) {
        (Ok(group), Ok(member)) => (group, member),
        (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine
                .select(&group, &member)
                .map(|_| None)
                .map_err(|e| FfiError::from(e.to_string()))
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.URLTest`: blocking probe of one urltest
/// group; JSON object member -> delay ms (reachable only).
pub(crate) unsafe fn impl_urltest(
    service: *mut SbService,
    group: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let group = match cstr_to_string(group) {
        Ok(group) => group,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    // with_running_engine drops the service lock before the
    // blocking probe: holding it (with_service) froze every
    // other command (select node included) for the whole test.
    with_running_engine(service, err_out, out_json, |engine, handle| {
        let delays = handle
            .block_on(engine.urltest_check(&group))
            .map_err(|e| e.to_string())?;
        Ok(Some(json!(delays).to_string()))
    })
}

/// SBR extension: GET `url` through the named
/// outbound/group's current leaf, returning the body.
/// Status-card exit-IP query per selector; routing rules
/// cannot select an outbound per app request.
pub(crate) unsafe fn impl_fetch_via_outbound(
    service: *mut SbService,
    outbound: *const c_char,
    url: *const c_char,
    out_body: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let (outbound, url) = match (cstr_to_string(outbound), cstr_to_string(url)) {
        (Ok(outbound), Ok(url)) => (outbound, url),
        (Err(message), _) | (_, Err(message)) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out_body, |engine, handle| {
        let body = handle
            .block_on(engine.fetch_via_outbound(&outbound, &url))
            .map_err(|e| e.to_string())?;
        Ok(Some(body))
    })
}

/// SBR extension: GET `url` through the actual route
/// rules, returning the body. Status-card exit-IP query:
/// a domestic IP-echo domain follows the domestic rule
/// exit, a foreign one the foreign rule exit.
pub(crate) unsafe fn impl_fetch_routed(
    service: *mut SbService,
    url: *const c_char,
    out_body: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let url = match cstr_to_string(url) {
        Ok(url) => url,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out_body, |engine, handle| {
        let body = handle
            .block_on(engine.fetch_routed(&url))
            .map_err(|e| e.to_string())?;
        Ok(Some(body))
    })
}

/// libbox `CommandClient.SetClashMode`. Unknown modes error
/// explicitly here (the clashmode manager itself no-ops).
pub(crate) unsafe fn impl_set_clash_mode(
    service: *mut SbService,
    mode: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let mode = match cstr_to_string(mode) {
        Ok(mode) => mode,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            if !engine
                .clash_mode_list()
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&mode))
            {
                return Err(FfiError::invalid(format!(
                    "unknown clash mode: {mode} (available: {})",
                    engine.clash_mode_list().join(", ")
                )));
            }
            engine.set_clash_mode(&mode);
            // Clash-mode change clears the kernel DNS cache
            // upstream; mirror to the host cache too.
            if let Some(clear) = inner.callbacks.clear_dns_cache {
                // SAFETY: host callback contract.
                unsafe { clear(inner.callbacks.user_data) };
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// JSON `{mode, mode_list}` (libbox `InitializeClashMode`).
pub(crate) unsafe fn impl_clash_mode(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            Ok(Some(
                json!({
                    "mode": engine.clash_mode(),
                    "mode_list": engine.clash_mode_list(),
                })
                .to_string(),
            ))
        },
        out_json,
    )
}

/// JSON array of groups (libbox `CommandGroup`):
/// `[{tag,type,selected,members:[{tag,delay_ms}]}]`,
/// `delay_ms` is null when unknown/unreachable.
pub(crate) unsafe fn impl_groups(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let groups: Vec<Value> = engine
                .groups_info()
                .iter()
                .map(|group| {
                    json!({
                        "tag": group.tag,
                        "type": group.group_type,
                        "selected": group.selected,
                        "members": group.members.iter().map(|member| json!({
                            "tag": member,
                            "delay_ms": group.delays.get(member),
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(Some(Value::Array(groups).to_string()))
        },
        out_json,
    )
}
