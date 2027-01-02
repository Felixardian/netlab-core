// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use crate::*;

/// JSON array `[{tag,type}]` incl. provider nodes and endpoints
/// (libbox `CommandOutbounds`).
pub(crate) unsafe fn impl_outbounds(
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
pub(crate) unsafe fn impl_providers(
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
pub(crate) unsafe fn impl_refresh_provider(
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
pub(crate) unsafe fn impl_provider_health_check(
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
pub(crate) unsafe fn impl_rule_sets(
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
pub(crate) unsafe fn impl_refresh_rule_set(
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
            .block_on(async {
                let cancel = engine.rule_sets_cancel();
                tokio::select! {
                    biased;
                    _ = cancel.notified() => Err(common::msg("rule-set refresh cancelled by stop")),
                    result = engine.refresh_rule_set(&tag) => result,
                }
            })
            .map(|_| None)
            .map_err(|e| e.to_string())
    })
}

/// JSON array of tracked connections (libbox
/// `CommandConnections`).
pub(crate) unsafe fn impl_connections(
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
                        "destination_ip": conn.destination_ip,
                        "source_ip": conn.source_ip,
                        "source_port": conn.source_port,
                        "process_path": conn.process_path,
                        "package_name": conn.package_name,
                        "user": conn.user,
                        "user_id": conn.user_id,
                    })
                })
                .collect();
            Ok(Some(Value::Array(connections).to_string()))
        },
        out_json,
    )
}

/// libbox `CommandClient.CloseConnection`.
pub(crate) unsafe fn impl_close_connection(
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
                Err(FfiError::from(format!("connection not found: {id}")))
            }
        },
        std::ptr::null_mut(),
    )
}

/// libbox `CommandClient.CloseConnections`.
pub(crate) unsafe fn impl_close_connections(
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
pub(crate) unsafe fn impl_status(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let (connections, connection_revision) = engine.connection_summary();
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
                    "generation": inner.generation,
                    "clash_mode": engine.clash_mode(),
                    "clash_mode_list": engine.clash_mode_list(),
                    "traffic_up": traffic_up,
                    "traffic_down": traffic_down,
                    "connections": connections,
                    "power": common::power::snapshot(),
                "connection_revision": connection_revision,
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

/// Tailscale status snapshot JSON (hub-native
/// `service.tailscaleStatus`): one entry per configured
/// tailscale endpoint with state/auth_url/self/peers/
/// exit_node_applied. Read-only; polling never starts an
/// endpoint. Requires a running service like the other
/// snapshot diagnostics.
pub(crate) unsafe fn impl_tailscale_status(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_running_engine(service, err_out, out_json, |engine, handle| {
        Ok(Some(
            handle
                .block_on(engine.tailscale_status_snapshot())
                .to_string(),
        ))
    })
}

/// Kernel memory snapshot JSON for the host memory page
/// (hub-native `service.memoryStats`; no libbox
/// counterpart). Fields with no live source are omitted
/// rather than fabricated: `udpFlows` only when TUN
/// inbounds are running (dispatcher accepted-UDP
/// sessions), `fakeIpV4Used`/`fakeIpV4Capacity` only when
/// a fakeip inet4 range is configured. There is no
/// GeoSite figure (official removed geoip/geosite in
/// favour of rule-sets) and no shared idle-buffer figure
/// (slab pools are pump-task-local). `*Estimate` fields
/// are lower-bound resident estimates of the named
/// structures (heap payload capacities + inline sizes;
/// allocator/hash-node/regex-program overhead excluded),
/// not process RSS.
pub(crate) unsafe fn impl_memory_stats(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let stats = engine.memory_stats();
            let mut out = json!({
                "connections": stats.connections,
                "natSlots": stats.nat_slots,
                "dnsCacheEntries": stats.dns_cache_entries,
                "dnsCacheCapacity": stats.dns_cache_capacity,
                "routeRules": stats.route_rules,
                "ruleSets": stats.rule_sets,
                "ruleSetBytesEstimate": stats.rule_set_bytes_estimate,
                "ruleSetOversizeRejected": stats.rule_set_oversize_rejected,
                "fakeIpBytesEstimate": stats.fakeip_bytes_estimate,
                "connectionRecordsEstimate": stats.connection_records_estimate,
                "dnsCacheBytesEstimate": stats.dns_cache_bytes_estimate,
                "ruleProgramBytesEstimate": stats.rule_program_bytes_estimate,
                // Boundedness batch 2: DNS gate drops,
                // permit-lease depths, singleflight
                // inflight/followers, pool pending.
                "dnsBounded": {
                    "exchangeInFlight": stats.dns_bounded.exchange_in_flight,
                    "exchangeGlobalLimit": stats.dns_bounded.exchange_global_limit,
                    "exchangePerServerLimit": stats.dns_bounded.exchange_per_server_limit,
                    "exchangePerServerTracked": stats.dns_bounded.exchange_per_server_tracked,
                    "exchangePerServerMaxInFlight": stats.dns_bounded.exchange_per_server_max_in_flight,
                    "gateDroppedGlobal": stats.dns_bounded.gate_dropped_global,
                    "gateDroppedPerServer": stats.dns_bounded.gate_dropped_per_server,
                    "refreshInFlight": stats.dns_bounded.refresh_in_flight,
                    "refreshLimit": stats.dns_bounded.refresh_limit,
                    "refreshDropped": stats.dns_bounded.refresh_dropped,
                    "refreshSkippedInflight": stats.dns_bounded.refresh_skipped_inflight,
                    "singleflightInflight": stats.dns_bounded.singleflight_inflight,
                    "singleflightFollowers": stats.dns_bounded.singleflight_followers,
                    "followerOverflow": stats.dns_bounded.follower_overflow,
                    "followerRetryExhausted": stats.dns_bounded.follower_retry_exhausted,
                    "refreshing": stats.dns_bounded.refreshing,
                    "localPlatformInFlight": stats.dns_bounded.local_platform_in_flight,
                    "localPlatformLimit": stats.dns_bounded.local_platform_limit,
                    "localPlatformDropped": stats.dns_bounded.local_platform_dropped,
                    "dohGates": stats.dns_bounded.doh_gates,
                    "connGates": stats.dns_bounded.conn_gates,
                    "dohPoolKeys": stats.dns_bounded.doh_pool_keys,
                    "dohIdleConnections": stats.dns_bounded.doh_idle_connections,
                    "dohH2Sessions": stats.dns_bounded.doh_h2_sessions,
                    "dohH2InFlight": stats.dns_bounded.doh_h2_in_flight,
                    "muxPoolKeys": stats.dns_bounded.mux_pool_keys,
                    "muxPending": stats.dns_bounded.mux_pending,
                },
                // Boundedness batch 4: log ring/pending
                // depths and monotonic drop counters
                // (clearLogs does not reset them).
                "logBounded": {
                    "ringEntries": stats.log.ring_entries,
                    "ringBytes": stats.log.ring_bytes,
                    "pendingEntries": stats.log.pending_entries,
                    "pendingBytes": stats.log.pending_bytes,
                    "truncated": stats.log.truncated,
                    "ringEvicted": stats.log.ring_evicted,
                    "pendingEvicted": stats.log.pending_evicted,
                    "warnSuppressedTotal": stats.log.warn_suppressed_total,
                    "fileWriteErrors": stats.log.file_write_errors,
                    "broadcastLagged": stats.log.broadcast_lagged,
                },
            });
            let mut udp_state_estimate = stats.udp_state_estimate as u64;
            if !inner.tun_handles.is_empty() {
                let mut udp_flows = 0u64;
                for handle in inner.tun_handles.values() {
                    let tun = handle.stats();
                    udp_flows += tun.dispatcher_udp_sessions;
                    udp_state_estimate += tun.dispatcher_udp_state_estimate;
                }
                out["udpFlows"] = json!(udp_flows);
            }
            out["udpStateEstimate"] = json!(udp_state_estimate);
            if let Some(capacity) = stats.fakeip_v4_capacity {
                out["fakeIpV4Used"] = json!(stats.fakeip_v4_used);
                out["fakeIpV4Capacity"] = json!(capacity);
            }
            Ok(Some(out.to_string()))
        },
        out_json,
    )
}

/// Drop releasable kernel caches / idle pooled
/// connections (hub-native `service.clearMemoryCaches`):
/// DNS response/reverse/ECH caches, idle DoH/DNS-mux/HTTP
/// pooled connections, retained closed-connection
/// records, process-owner cache. Running connections,
/// fakeip mappings, rule-sets and configuration are
/// untouched. Returns what was dropped;
/// `releasedBytesEstimate` covers only the measured
/// caches/records (idle connection stream buffers are
/// not measurable), so it is a lower bound.
pub(crate) unsafe fn impl_clear_memory_caches(
    service: *mut SbService,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let report = engine.clear_memory_caches();
            Ok(Some(
                json!({
                    "dnsCacheEntries": report.dns_cache_entries,
                    "dnsReverseEntries": report.dns_reverse_entries,
                    "dohIdleConnections": report.doh_idle_connections,
                    "dohH2IdleSessions": report.doh_h2_idle_sessions,
                    "dnsMuxIdleConnections": report.dns_mux_idle_connections,
                    "echCacheEntries": report.ech_cache_entries,
                    "httpTransports": report.http_transports,
                    "httpIdleConnections": report.http_idle_connections,
                    "httpRetiredSessions": report.http_retired_sessions,
                    "recentConnectionRecords": report.recent_connection_records,
                    "ownerCacheEntries": report.owner_cache_entries,
                    "releasedBytesEstimate": report.released_bytes_estimate,
                    "poolBuffersReleased": report.pool_buffers_released,
                    "allocatorCollect": report.allocator_collect,
                })
                .to_string(),
            ))
        },
        out_json,
    )
}

/// Graded host memory-pressure trim (hub-native
/// `service.trimMemory`, detail batch 6): the host forwards
/// Android onTrimMemory's TRIM_MEMORY_* level (onLowMemory
/// as 80); the kernel maps it to Moderate/Low/Critical and
/// releases pool/caches/allocator pages accordingly, with
/// coalescing against callback bursts. Unknown levels are
/// an explicit error, never a guessed severity. Official
/// libbox has no equivalent entry (oom-killer only).
pub(crate) unsafe fn impl_trim_memory(
    service: *mut SbService,
    level: i64,
    out_json: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let level = i32::try_from(level)
                .ok()
                .and_then(common::MemoryTrimLevel::from_android_trim_level)
                .ok_or_else(|| {
                    format!(
                        "service.trimMemory: unknown Android trim level {level} (expected 5, 10, 15, 20, 40, 60 or 80)"
                    )
                })?;
            let engine = inner.ensure_engine()?;
            let report = engine.trim_memory(level);
            Ok(Some(
                json!({
                    "level": level.as_str(),
                    "coalesced": report.coalesced,
                    "poolBuffersReleased": report.pool_buffers_released,
                    "cachesCleared": report.caches_cleared,
                    "releasedBytesEstimate": report.released_bytes_estimate,
                    "allocatorCollect": report.allocator_collect,
                })
                .to_string(),
            ))
        },
        out_json,
    )
}
