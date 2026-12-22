// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// libbox `CommandServer.WriteMessage`: inject a host log line
/// (level: 0 panic .. 6 trace, `log/level.go`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_write_log(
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
        0 => LogLevel::Panic,
        1 => LogLevel::Fatal,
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
#[no_mangle]
pub unsafe extern "C" fn sbffi_clear_logs(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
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

/// Push host environment values as JSON (any subset):
/// `{network_type, network_is_expensive, network_is_constrained,
/// wifi_ssid, wifi_bssid, gateway_mac_addresses[],
/// process_name, process_path, package_name, user,
/// user_id, interface_addresses[]}`.
/// Null clears a field. Feeds route/DNS platform conditions.
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_host_environment(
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
                    "network_is_expensive" => {
                        env.network_is_expensive = field.as_bool();
                    }
                    "network_is_constrained" => {
                        env.network_is_constrained = field.as_bool();
                    }
                    "user_id" => {
                        env.user_id = field.as_i64().map(|v| v as i32);
                    }
                    "gateway_mac_addresses" => match field.as_array() {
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
                        None => problems.push("gateway_mac_addresses must be an array".to_string()),
                    },
                    "interface_addresses" => match field.as_array() {
                        Some(items) => {
                            let mut addresses = Vec::new();
                            for item in items {
                                match item.as_str().and_then(|s| s.parse().ok()) {
                                    Some(ip) => addresses.push(ip),
                                    None => {
                                        problems.push(format!("invalid interface address: {item}"))
                                    }
                                }
                            }
                            env.interface_addresses = addresses;
                        }
                        None => problems.push("interface_addresses must be an array".to_string()),
                    },
                    other => problems.push(format!("unknown host environment field: {other}")),
                }
            }
            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
            inner.host_environment = env.clone();
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
            }
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Re-pull wifi state + interfaces from host callbacks
/// (call on network change; libbox monitors push the same data).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_platform_state(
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
#[no_mangle]
pub unsafe extern "C" fn sbffi_update_default_interface(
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
    // route.auto_detect_interface egress binding uses the pushed
    // default interface when no protect callback is registered
    // (common::platform).
    let previous = common::default_interface();
    let interface_changed = previous.name != name || previous.index != interface_index;
    common::set_default_interface(common::DefaultInterface {
        name,
        index: interface_index,
    });
    with_service(
        service,
        err_out,
        |inner| {
            inner.host_environment.network_type = Some(network_type.to_string());
            inner.host_environment.network_is_expensive = Some(is_expensive != 0);
            inner.host_environment.network_is_constrained = Some(is_constrained != 0);
            let env = inner.host_environment.clone();
            if let Some(engine) = &inner.engine {
                engine.set_host_environment(env);
                if interface_changed {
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
#[no_mangle]
pub unsafe extern "C" fn sbffi_send_notification(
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
            let send = inner
                .callbacks
                .send_notification
                .ok_or_else(|| "host did not register a send_notification callback".to_string())?;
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
                Err(format!("host send_notification failed (code {code})"))
            }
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
#[no_mangle]
pub unsafe extern "C" fn sbffi_set_vpn_lifecycle(
    _service: *mut SbService,
    state: i32,
    routes_withdrawn: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let Some(lifecycle) = common::VpnLifecycle::from_code(state) else {
            return fail(
                err_out,
                SBFFI_INVALID,
                format!("unknown VPN lifecycle state: {state}"),
            );
        };
        common::set_vpn_lifecycle(common::VpnProtectState {
            lifecycle,
            routes_withdrawn: routes_withdrawn != 0,
        });
        SBFFI_OK
    })
}
