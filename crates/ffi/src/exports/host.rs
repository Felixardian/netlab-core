// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

/// libbox `CommandServer.WriteMessage`: inject a host log line
/// (level: 2 error .. 6 trace, `log/level.go`). Panic (0)
/// and fatal (1) are refused (E23): upstream those levels
/// panic/exit the process, so a host injecting one through
/// writeLog would kill the app it is logging for.
pub(crate) unsafe fn impl_write_log(
    service: *mut SbService,
    level: i32,
    message: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let message = match cstr_to_string(message) {
        Ok(message) => message,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let level = match level {
        0 | 1 => {
            return fail(
                err_out,
                SBFFI_INVALID,
                "writeLog level must be 2..=6 (panic/fatal cannot be injected)",
            )
        }
        2 => LogLevel::Error,
        3 => LogLevel::Warn,
        4 => LogLevel::Info,
        5 => LogLevel::Debug,
        6 => LogLevel::Trace,
        _ => {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown log level: {level}"),
            )
        }
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.logger().log(level, message);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.ClearLogs`.
pub(crate) unsafe fn impl_clear_logs(service: *mut SbService, err_out: *mut *mut c_char) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.logger().clear();
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Buffered log entries as JSON
/// `{"logs":[{"level","message","at","tag"}],
/// "metadata":{...}}`, oldest first (hub `service.logs`,
/// E23). `metadata` carries the batch-4 boundedness
/// counters/depths (same shape as `service.memoryStats`
/// `logBounded`); drops are counted there, never logged.
/// The ring is enabled for ffi services at engine build;
/// entries logged before that (none: build precedes any
/// log) or while log.disabled are absent.
pub(crate) unsafe fn impl_logs(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let stats = engine.logger().stats();
            let logs: Vec<Value> = engine
                .logger()
                .entries()
                .iter()
                .map(|entry| {
                    json!({
                        "level": entry.level.name(),
                        "message": entry.message,
                        "at": entry.at,
                        "tag": entry.tag,
                    })
                })
                .collect();
            Ok(Some(
                json!({
                    "logs": logs,
                    "metadata": {
                        "ringEntries": stats.ring_entries,
                        "ringBytes": stats.ring_bytes,
                        "pendingEntries": stats.pending_entries,
                        "pendingBytes": stats.pending_bytes,
                        "truncated": stats.truncated,
                        "ringEvicted": stats.ring_evicted,
                        "pendingEvicted": stats.pending_evicted,
                        "warnSuppressedTotal": stats.warn_suppressed_total,
                        "fileWriteErrors": stats.file_write_errors,
                        "broadcastLagged": stats.broadcast_lagged,
                    },
                })
                .to_string(),
            ))
        },
        out,
    )
}

/// Push host environment values as JSON (any subset):
/// `{network_type, network_is_expensive, network_is_constrained,
/// wifi_ssid, wifi_bssid, gateway_mac_addresses[],
/// process_name, process_path, package_name, user,
/// user_id, interface_addresses[]}`.
/// Null clears a field. Feeds route/DNS platform conditions.
pub(crate) unsafe fn impl_update_host_environment(
    service: *mut SbService,
    environment_json: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let text = match cstr_to_string(environment_json) {
        Ok(text) => text,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let value: Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid host environment JSON: {e}"))?;
            let obj = value
                .as_object()
                .ok_or_else(|| "host environment must be a JSON object".to_string())?;
            let mut env = inner.host_environment.clone();
            let mut problems = Vec::new();
            for (key, field) in obj {
                let mut text_field = |target: &mut Option<String>| match field {
                    Value::Null => *target = None,
                    Value::String(s) => *target = Some(s.clone()),
                    _ => problems.push(format!("{key} must be a string or null")),
                };
                match key.as_str() {
                    "network_type" => text_field(&mut env.network_type),
                    "wifi_ssid" => text_field(&mut env.wifi_ssid),
                    "wifi_bssid" => text_field(&mut env.wifi_bssid),
                    "process_name" => text_field(&mut env.process_name),
                    "process_path" => text_field(&mut env.process_path),
                    "package_name" => text_field(&mut env.package_name),
                    "user" => text_field(&mut env.user),
                    // Wrong-typed values used to silently
                    // clear the field (as_bool/as_i64 None)
                    // or truncate (i64 as i32) (E14).
                    "network_is_expensive" => match field {
                        Value::Null => env.network_is_expensive = None,
                        Value::Bool(value) => env.network_is_expensive = Some(*value),
                        _ => problems
                            .push("network_is_expensive must be a boolean or null".to_string()),
                    },
                    "network_is_constrained" => match field {
                        Value::Null => env.network_is_constrained = None,
                        Value::Bool(value) => env.network_is_constrained = Some(*value),
                        _ => problems
                            .push("network_is_constrained must be a boolean or null".to_string()),
                    },
                    "user_id" => match field {
                        Value::Null => env.user_id = None,
                        Value::Number(number) => {
                            match number.as_i64().and_then(|v| i32::try_from(v).ok()) {
                                Some(value) => env.user_id = Some(value),
                                None => problems
                                    .push("user_id must be a 32-bit integer or null".to_string()),
                            }
                        }
                        _ => problems.push("user_id must be a 32-bit integer or null".to_string()),
                    },
                    "gateway_mac_addresses" => match field {
                        Value::Null => env.gateway_mac_addresses = Vec::new(),
                        _ => match field.as_array() {
                            Some(items) => {
                                let mut macs = Vec::new();
                                for item in items {
                                    match item.as_str() {
                                        Some(mac) => macs.push(mac.to_string()),
                                        None => problems
                                            .push(format!("invalid gateway MAC address: {item}")),
                                    }
                                }
                                env.gateway_mac_addresses = macs;
                            }
                            None => problems
                                .push("gateway_mac_addresses must be an array or null".to_string()),
                        },
                    },
                    "interface_addresses" => match field {
                        Value::Null => env.interface_addresses = Vec::new(),
                        _ => match field.as_array() {
                            Some(items) => {
                                let mut addresses = Vec::new();
                                for item in items {
                                    match item.as_str().and_then(|s| s.parse().ok()) {
                                        Some(ip) => addresses.push(ip),
                                        None => problems
                                            .push(format!("invalid interface address: {item}")),
                                    }
                                }
                                env.interface_addresses = addresses;
                            }
                            None => problems
                                .push("interface_addresses must be an array or null".to_string()),
                        },
                    },
                    other => problems.push(format!("unknown host environment field: {other}")),
                }
            }
            if !problems.is_empty() {
                return Err(FfiError::invalid(problems.join("; ")));
            }
            // Canonicalize host vocabulary (Wi-Fi/mobile/
            // wired/...) to the rule-matching values, then
            // apply the same ResetNetwork matrix as the
            // other entrances: a type/SSID/BSSID/expensive/
            // constrained change while running resets
            // pooled sessions instead of riding the old
            // network. Pre-start pushes only store the
            // environment (no connections, and no forced
            // urltest recheck at cold start).
            env.normalize_network_types();
            let network_changed = inner.host_environment.network_identity_changed(&env);
            inner.host_environment = env.clone();
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
                if network_changed && inner.started_at.is_some() {
                    engine.reset_network();
                }
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Re-pull wifi state + interfaces from host callbacks
/// (call on network change; libbox monitors push the same data).
pub(crate) unsafe fn impl_refresh_platform_state(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            inner.refresh_platform_state_locked(&engine);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Default-interface monitor event (libbox
/// `InterfaceUpdateListener.UpdateDefaultInterface`):
/// interface_type 0 wifi / 1 cellular / 2 ethernet / 3 other.
pub(crate) unsafe fn impl_update_default_interface(
    service: *mut SbService,
    interface_name: *const c_char,
    interface_index: i32,
    interface_type: i32,
    is_expensive: i32,
    is_constrained: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let name = match cstr_to_string(interface_name) {
        Ok(name) => name,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let network_type = match interface_type {
        0 => "wifi",
        1 => "cellular",
        2 => "ethernet",
        3 => "other",
        _ => {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown interface type: {interface_type}"),
            )
        }
    };
    with_service(
        service,
        err_out,
        |inner| {
            // route.auto_detect_interface egress binding
            // uses the pushed default interface when no
            // protect callback is registered. The global is
            // set only after the service validated (E19):
            // a null/unknown service must not move it.
            let previous = ::platform::default_interface();
            let previous_env = inner.host_environment.clone();
            // index -1 (or an empty name) is the host's
            // "no default network" publication: clear the
            // network identity instead of keeping the last
            // network's type. Retain this explicit pause across a
            // pre-start publication until a default interface returns.
            let no_network = interface_index < 0 || name.is_empty();
            let (name, interface_index) = if no_network {
                (String::new(), -1)
            } else {
                (name, interface_index)
            };
            let interface_changed = inner.network_paused != no_network
                || previous.name != name
                || previous.index != interface_index;
            inner.network_paused = no_network;
            ::platform::sync_default_host_interface(&name, network_type, &previous.name);
            ::platform::set_default_interface(::platform::DefaultInterface {
                name,
                index: interface_index,
            });
            // A monitor push may precede enumeration. Never carry over the
            // last network's socket owners, resolver addresses or Wi-Fi ID.
            if no_network
                || interface_changed
                || previous_env.network_type.as_deref() != Some(network_type)
            {
                inner.host_environment.clear_network_fields();
            }
            if !no_network {
                inner.host_environment.network_type = Some(network_type.to_string());
                inner.host_environment.network_is_expensive = Some(is_expensive != 0);
                inner.host_environment.network_is_constrained = Some(is_constrained != 0);
            }
            let env = inner.host_environment.clone();
            // Same ResetNetwork matrix as the other
            // entrances: name/index, type, and the
            // expensive/constrained flags all count — a
            // same-interface metered/type flip is still a
            // network change for pooled sessions. Only
            // while running (pre-start has no connections
            // and must not force a urltest recheck).
            let network_changed = interface_changed || previous_env.network_identity_changed(&env);
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
                engine.set_network_paused(no_network);
                if network_changed && inner.started_at.is_some() {
                    // notifyInterfaceUpdate -> ResetNetwork.
                    engine.reset_network();
                }
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Ask the host to show a notification (libbox
/// `PlatformInterface.SendNotification` passthrough; errors
/// explicitly when the host registered no callback).
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn impl_send_notification(
    service: *mut SbService,
    identifier: *const c_char,
    type_name: *const c_char,
    type_id: i32,
    title: *const c_char,
    body: *const c_char,
    open_url: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let fields = [identifier, type_name, title, body, open_url]
        .iter()
        .map(|ptr| {
            if ptr.is_null() {
                Ok(String::new())
            } else {
                cstr_to_string(*ptr)
            }
        })
        .collect::<Result<Vec<_>, _>>();
    let fields = match fields {
        Ok(fields) => fields,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let send = inner.callbacks.send_notification.ok_or_else(|| {
                FfiError::from("host did not register a send_notification callback".to_string())
            })?;
            let cfields: Vec<CString> = fields
                .iter()
                .map(|f| CString::new(f.replace('\0', " ")).unwrap_or_default())
                .collect();
            // SAFETY: host callback contract.
            let code = unsafe {
                send(
                    inner.callbacks.user_data,
                    cfields[0].as_ptr(),
                    cfields[1].as_ptr(),
                    type_id,
                    cfields[2].as_ptr(),
                    cfields[3].as_ptr(),
                    cfields[4].as_ptr(),
                )
            };
            if code == 0 {
                Ok(None)
            } else {
                Err(FfiError::from(format!(
                    "host send_notification failed (code {code})"
                )))
            }
        },
        std::ptr::null_mut(),
    )
}

/// Explicit ResetNetwork (hub `service.resetNetwork`):
/// the host calls this when it knows the network changed
/// in a way the pushed fields cannot express (same
/// interface name/type/SSID, new underlying network).
/// Closes tracked connections and every pooled outbound
/// session and force-rechecks urltest groups. A stopped
/// service is a no-op success.
pub(crate) unsafe fn impl_reset_network(service: *mut SbService, err_out: *mut *mut c_char) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            if inner.started_at.is_some() {
                if let Some(engine) = &inner.engine {
                    engine.reset_network();
                }
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Report the host VPN lifecycle for the R5 fail-closed
/// protect gate (`common::platform`): state 0 unmanaged,
/// 1 starting, 2 running, 3 stopping, 4 stopped, 5 revoked;
/// `routes_withdrawn` non-zero confirms VPN routes no longer
/// capture egress (direct allowed in stopped/revoked, and in
/// starting before first establish). Deliberately takes no
/// service lock and ignores `service` (may be NULL): the host
/// must report `running` from inside the `open_tun` callback
/// and `stopping` while a start/stop call holds the service
/// lock, so locking here would deadlock. The state is
/// process-wide, like the protector registry.
///
/// A transition into `revoked` also runs ResetNetwork on
/// the running engine (via the weak active-engine
/// registry, still no service lock): the TUN and the
/// network under every pooled session are gone, so
/// tracked connections and session pools must not ride
/// them while the host decides to stop/restart. The
/// engine itself is not stopped — that stays the host's
/// call.
#[cfg(test)]
pub(crate) unsafe fn impl_set_vpn_lifecycle(
    service: *mut SbService,
    state: i32,
    routes_withdrawn: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    // Legacy untagged report (old hosts): generation 0.
    // SAFETY: same contract as impl_set_vpn_lifecycle_gen.
    unsafe { impl_set_vpn_lifecycle_gen(service, state, routes_withdrawn, 0, err_out).0 }
}

/// Generation-tagged form: `generation` is the value the
/// host read from `service.status` / the start result for
/// the service instance this report belongs to. A report
/// tagged with an older generation than the current one
/// is a late callback from a superseded service and is
/// ignored (still SBFFI_OK: the host did nothing wrong).
pub(crate) unsafe fn impl_set_vpn_lifecycle_gen(
    _service: *mut SbService,
    state: i32,
    routes_withdrawn: i32,
    generation: u64,
    err_out: *mut *mut c_char,
) -> (i32, bool) {
    let mut accepted = false;
    let code = guard(err_out, || {
        let Some(lifecycle) = ::platform::VpnLifecycle::from_code(state) else {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown VPN lifecycle state: {state}"),
            );
        };
        let previous = ::platform::host::report_vpn_lifecycle(::platform::VpnProtectState {
            lifecycle,
            routes_withdrawn: routes_withdrawn != 0,
            generation,
        });
        accepted = previous.is_some();
        if lifecycle == ::platform::VpnLifecycle::Revoked
            && previous.is_some_and(|old| old != ::platform::VpnLifecycle::Revoked)
        {
            crate::service::reset_active_engine_network();
        }
        SBFFI_OK
    });
    (code, accepted)
}
