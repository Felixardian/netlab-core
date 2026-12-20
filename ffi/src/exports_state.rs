// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// JSON array `[{tag,type}]` incl. provider nodes and endpoints
/// (libbox `CommandOutbounds`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_outbounds(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let outbounds: Vec<Value> = engine
                .outbounds_info()
                .iter()
                .map(|o| json!({"tag": o.tag, "type": o.outbound_type}))
                .collect();
            Ok(Some(Value::Array(outbounds).to_string()))
        },
        out_json,
    )
}

/// JSON array of providers with nodes/subscription (SBR
/// `ui_providers.go` runtime state).
#[no_mangle]
pub unsafe extern "C" fn sbffi_providers(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let providers: Vec<Value> = engine
                .providers_info()
                .iter()
                .map(|provider| {
                    json!({
                        "tag": provider.tag,
                        "type": provider.provider_type,
                        "nodes": provider.nodes,
                        "updated_at": provider.updated_at_unix,
                        "subscription": provider.subscription.map(|info| json!({
                            "upload": info.upload,
                            "download": info.download,
                            "total": info.total,
                            "expire": info.expire,
                        })),
                    })
                })
                .collect();
            Ok(Some(Value::Array(providers).to_string()))
        },
        out_json,
    )
}

/// Refresh one provider now (blocking; failure keeps old nodes).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_provider(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        handle
            .block_on(engine.refresh_provider(&tag))
            .map(|_| None)
            .map_err(|e| e.to_string())
    })
}

/// Provider health check (blocking); JSON member -> delay ms.
#[no_mangle]
pub unsafe extern "C" fn sbffi_provider_health_check(
    service: *mut SbService,
    tag: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, out_json, |engine, handle| {
        let delays = handle
            .block_on(engine.provider_health_check(&tag))
            .map_err(|e| e.to_string())?;
        Ok(Some(json!(delays).to_string()))
    })
}

/// JSON array of rule-sets with load state (SBR
/// `ui_rule_set.go` runtime state).
#[no_mangle]
pub unsafe extern "C" fn sbffi_rule_sets(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let rule_sets: Vec<Value> = engine
                .rule_sets_info()
                .iter()
                .map(|set| {
                    json!({
                        "tag": set.tag,
                        "type": set.rule_set_type,
                        "loaded": set.loaded,
                        "rule_count": set.rule_count,
                        "updated_at": set.updated_at_unix,
                    })
                })
                .collect();
            Ok(Some(Value::Array(rule_sets).to_string()))
        },
        out_json,
    )
}

/// Refresh one remote rule-set now (blocking).
#[no_mangle]
pub unsafe extern "C" fn sbffi_refresh_rule_set(
    service: *mut SbService,
    tag: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let tag = match cstr_to_string(tag) {
        Ok(tag) => tag,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_running_engine(service, err_out, std::ptr::null_mut(), |engine, handle| {
        handle
            .block_on(engine.refresh_rule_set(&tag))
            .map(|_| None)
            .map_err(|e| e.to_string())
    })
}

/// JSON array of tracked connections (libbox
/// `CommandConnections`).
#[no_mangle]
pub unsafe extern "C" fn sbffi_connections(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let connections: Vec<Value> = engine
                .connections_info()
                .iter()
                .map(|conn| {
                    json!({
                        "id": conn.id,
                        "inbound": conn.inbound,
                        "network": conn.network,
                        "host": conn.host,
                        "destination_port": conn.destination_port,
                        "source": conn.source,
                        "outbound": conn.outbound,
                        "start": conn.start_unix,
                        "upload": conn.upload,
                        "download": conn.download,
                    })
                })
                .collect();
            Ok(Some(Value::Array(connections).to_string()))
        },
        out_json,
    )
}

/// libbox `CommandClient.CloseConnection`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connection(
    service: *mut SbService,
    id: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let id = match cstr_to_string(id) {
        Ok(id) => id,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            if engine.close_connection(&id) {
                Ok(None)
            } else {
                Err(format!("connection not found: {id}"))
            }
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.CloseConnections`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_close_connections(
    service: *mut SbService,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.close_all_connections();
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Status snapshot JSON (libbox `CommandStatus` +
/// `GetStartedAt`): started_at, clash mode, traffic totals,
/// connection/udp-session counts, inbound listen addresses,
/// NTP state.
#[no_mangle]
pub unsafe extern "C" fn sbffi_status(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let (traffic_up, traffic_down) = engine.traffic_totals();
            let ntp = engine.ntp_status();
            let listen: HashMap<String, String> = inner
                .listen_addrs
                .iter()
                .map(|(tag, addr)| (tag.clone(), addr.to_string()))
                .collect();
            Ok(Some(
                json!({
                    "started_at": inner.started_at,
                    "clash_mode": engine.clash_mode(),
                    "clash_mode_list": engine.clash_mode_list(),
                    "traffic_up": traffic_up,
                    "traffic_down": traffic_down,
                    "connections": engine.connections_info().len(),
                    "udp_sessions": engine.udp_session_count(),
                    "inbounds": engine.inbounds_info().iter()
                        .map(|i| json!({"tag": i.tag, "type": i.outbound_type}))
                        .collect::<Vec<_>>(),
                    "listen": listen,
                    "tun_inbounds": inner.tun_handles.keys().collect::<Vec<_>>(),
                    "ntp": {
                        "server": ntp.server,
                        "last_sync": ntp.last_sync_unix,
                        "offset_ms": ntp.offset_ms,
                        "last_error": ntp.last_error,
                    },
                })
                .to_string(),
            ))
        },
        out_json,
    )
}
