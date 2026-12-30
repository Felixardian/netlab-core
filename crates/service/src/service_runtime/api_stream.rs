// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Produce one server stream; returns the final gRPC status.
/// Messages go to `tx`; a closed receiver means the client
/// disconnected and the producer stops at its next poll.
pub(crate) async fn api_stream_produce(
    engine: Arc<ServiceManager>,
    method: String,
    request: Vec<u8>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    macro_rules! send {
        ($msg:expr) => {
            if tx.send($msg).await.is_err() {
                return (GRPC_OK, String::new());
            }
        };
    }
    match method.as_str() {
        "SubscribeServiceStatus" => {
            // ServiceStatus{status=STARTED}; this runtime only
            // serves the api once the instance is started.
            let mut out = Vec::new();
            pw::int32(&mut out, 1, 2);
            send!(out);
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "SubscribeLog" => {
            // daemon SubscribeLog: initial reset with saved
            // lines, then live entries from the observable
            // push channel.
            let mut subscription = engine.logger().subscribe();
            let saved: Vec<(i32, String)> = engine
                .logger()
                .entries()
                .iter()
                .map(|e| (log_level_proto(e.level), e.payload()))
                .collect();
            let mut out = Vec::new();
            for (level, message) in &saved {
                let mut entry = Vec::new();
                pw::int32(&mut entry, 1, *level);
                pw::string(&mut entry, 2, message);
                pw::message(&mut out, 1, &entry);
            }
            pw::boolean(&mut out, 2, true);
            send!(out);
            loop {
                // Detail batch 6: disconnect is an event
                // (Sender::closed), not a 250ms poll.
                let entry = tokio::select! {
                    entry = subscription.recv() => entry,
                    _ = tx.closed() => {
                        return (GRPC_OK, String::new());
                    }
                };
                match entry {
                    Ok(entry) => {
                        let mut out = Vec::new();
                        let mut item = Vec::new();
                        pw::int32(&mut item, 1, log_level_proto(entry.level));
                        pw::string(&mut item, 2, &entry.payload());
                        pw::message(&mut out, 1, &item);
                        pw::boolean(&mut out, 2, false);
                        send!(out);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        // Batch 4: lag is counted, not logged.
                        engine.logger().record_broadcast_lagged(skipped);
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return (GRPC_OK, String::new());
                    }
                }
            }
        }
        "SubscribeStatus" => {
            let interval = api_interval(&request);
            let (mut last_up, mut last_down) = engine.traffic_totals();
            send!(api_status_message(&engine, 0, 0));
            loop {
                if !api_sleep_or_closed(&tx, interval).await {
                    return (GRPC_OK, String::new());
                }
                let (up, down) = engine.traffic_totals();
                let message = api_status_message(
                    &engine,
                    up as i64 - last_up as i64,
                    down as i64 - last_down as i64,
                );
                last_up = up;
                last_down = down;
                send!(message);
            }
        }
        "SubscribeGroups" | "SubscribeOutbounds" | "SubscribeUSBIPServerStatus" => {
            let build = |engine: &ServiceManager| match method.as_str() {
                "SubscribeGroups" => api_groups_message(engine),
                "SubscribeOutbounds" => api_outbounds_message(engine),
                _ => api_usbip_status_message(engine),
            };
            let mut last = build(&engine);
            send!(last.clone());
            // Detail batch 6: no group/outbound change
            // notify exists, so this stays a diff poll, but
            // idle rounds back off 250ms -> 2s cap instead
            // of rebuilding the snapshot 4x/s for the whole
            // subscription; a change resets to 250ms.
            let mut backoff =
                common::WakeBackoff::new(Duration::from_millis(250), Duration::from_secs(2));
            loop {
                if !api_sleep_or_closed(&tx, backoff.next_idle()).await {
                    return (GRPC_OK, String::new());
                }
                let current = build(&engine);
                if current != last {
                    backoff.reset();
                    last = current.clone();
                    send!(current);
                }
            }
        }
        "SubscribeClashMode" => {
            if engine.clash_mode_list().is_empty() {
                // daemon: codes.NotFound "clash mode not available"
                // when no clash mode is configured. This runtime
                // always has a mode list (Rule default), so this
                // is only a guard.
                return (GRPC_NOT_FOUND, "clash mode not available".into());
            }
            let mut last = String::new();
            loop {
                let mode = engine.clash_mode();
                if mode != last {
                    last = mode.clone();
                    let mut out = Vec::new();
                    pw::string(&mut out, 3, &mode);
                    send!(out);
                }
                if !api_sleep_or_closed(&tx, Duration::from_millis(250)).await {
                    return (GRPC_OK, String::new());
                }
            }
        }
        "SubscribeConnections" => {
            let interval = api_interval(&request);
            // daemon buildInitialConnectionState: NEW events +
            // reset. Closed-connection history is not kept by
            // this runtime, so only active connections appear.
            let mut snapshots: HashMap<String, ApiConnSnapshot> = HashMap::new();
            let mut initial = Vec::new();
            {
                let mut infos: Vec<_> = engine.host().connections_snapshot();
                infos.sort_by(|a, b| a.id.cmp(&b.id));
                for info in infos {
                    let proto = api_connection_proto(&engine, &info);
                    let event = api_connection_event(0, &info.id, Some(&proto), 0, 0, 0);
                    pw::message(&mut initial, 1, &event);
                    snapshots.insert(
                        info.id.clone(),
                        ApiConnSnapshot {
                            uplink: info.upload.load(Ordering::Relaxed) as i64,
                            downlink: info.download.load(Ordering::Relaxed) as i64,
                            had_traffic: false,
                            info: info.clone(),
                        },
                    );
                }
            }
            pw::boolean(&mut initial, 2, true);
            send!(initial);
            loop {
                if !api_sleep_or_closed(&tx, interval).await {
                    return (GRPC_OK, String::new());
                }
                // daemon buildTrafficUpdates.
                let mut events: Vec<Vec<u8>> = Vec::new();
                let infos: Vec<_> = {
                    let mut infos: Vec<_> = engine.host().connections_snapshot();
                    infos.sort_by(|a, b| a.id.cmp(&b.id));
                    infos
                };
                let active: std::collections::HashSet<&str> =
                    infos.iter().map(|i| i.id.as_str()).collect();
                for info in &infos {
                    let up = info.upload.load(Ordering::Relaxed) as i64;
                    let down = info.download.load(Ordering::Relaxed) as i64;
                    match snapshots.get_mut(&info.id) {
                        None => {
                            let proto = api_connection_proto(&engine, info);
                            events.push(api_connection_event(0, &info.id, Some(&proto), 0, 0, 0));
                            snapshots.insert(
                                info.id.clone(),
                                ApiConnSnapshot {
                                    uplink: up,
                                    downlink: down,
                                    had_traffic: false,
                                    info: info.clone(),
                                },
                            );
                        }
                        Some(snapshot) => {
                            let up_delta = up - snapshot.uplink;
                            let down_delta = down - snapshot.downlink;
                            if up_delta > 0 || down_delta > 0 {
                                snapshot.uplink = up;
                                snapshot.downlink = down;
                                snapshot.had_traffic = true;
                                events.push(api_connection_event(
                                    1, &info.id, None, up_delta, down_delta, 0,
                                ));
                            } else if snapshot.had_traffic {
                                snapshot.uplink = up;
                                snapshot.downlink = down;
                                snapshot.had_traffic = false;
                                events.push(api_connection_event(1, &info.id, None, 0, 0, 0));
                            }
                        }
                    }
                }
                let closed_ids: Vec<String> = snapshots
                    .keys()
                    .filter(|id| !active.contains(id.as_str()))
                    .cloned()
                    .collect();
                for id in closed_ids {
                    let snapshot = snapshots.remove(&id).unwrap();
                    let closed_at = unix_now() as i64 * 1000;
                    // Final copy with closing totals +
                    // Connection.closedAt (13).
                    let mut proto = api_connection_proto(&engine, &snapshot.info);
                    pw::int64(&mut proto, 13, closed_at);
                    events.push(api_connection_event(2, &id, Some(&proto), 0, 0, closed_at));
                }
                if !events.is_empty() {
                    let mut out = Vec::new();
                    for event in events {
                        pw::message(&mut out, 1, &event);
                    }
                    send!(out);
                }
            }
        }
        "SubscribeNotifications" => {
            // No notification source calls SendNotification in
            // this runtime; the stream stays open like the
            // official one with no events.
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "SubscribeVPNStatus" => {
            // daemon SubscribeVPNStatus: current status
            // immediately, then on change (poll + dedupe).
            let mut last = api_vpn_status_message(&engine);
            send!(last.clone());
            loop {
                if !api_sleep_or_closed(&tx, Duration::from_millis(500)).await {
                    return (GRPC_OK, String::new());
                }
                let next = api_vpn_status_message(&engine);
                if next != last {
                    last = next;
                    send!(last.clone());
                }
            }
        }
        "SubscribeOpenConnectStatus" | "SubscribeOpenVPNStatus" | "SubscribeIKEv2Status" => {
            let endpoint_type = match method.as_str() {
                "SubscribeOpenConnectStatus" => "openconnect",
                "SubscribeOpenVPNStatus" => "openvpn-client",
                _ => "ikev2-client",
            };
            // Official subscribeEndpointStatus sends the current
            // status immediately, then on change (poll + dedupe
            // here; the engine records transitions).
            let mut last = api_endpoint_status_message(&engine, endpoint_type);
            send!(last.clone());
            loop {
                if !api_sleep_or_closed(&tx, Duration::from_millis(500)).await {
                    return (GRPC_OK, String::new());
                }
                let next = api_endpoint_status_message(&engine, endpoint_type);
                if next != last {
                    last = next;
                    send!(last.clone());
                }
            }
        }
        "SubscribeTaildropInbox" => {
            let tag = api_request_endpoint_tag(&request);
            let mut out = Vec::new();
            match api_resolve_tailscale_provider(&engine, &tag) {
                Ok(()) => {
                    // A nil inbox still identifies its Tailscale endpoint.
                    if let Some(endpoint) = engine.options.endpoints.iter().find(|ep| {
                        ep.type_name() == "tailscale" && (tag.is_empty() || ep.tag == tag)
                    }) {
                        pw::string(&mut out, 1, &endpoint.tag);
                    }
                }
                Err((GRPC_NOT_FOUND, _)) => {}
                Err(error) => return error,
            }
            send!(out);
            tx.closed().await;
            (GRPC_OK, String::new())
        }
        "SubscribeTailscaleStatus" => {
            let configured = engine
                .options
                .endpoints
                .iter()
                .any(|e| e.type_name() == "tailscale");
            if configured {
                return (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         the tailscale endpoint runs via the tsnet sidecar, but this api surface is not wired to it"
                    ),
                );
            }
            // Official taildrop nil provider: one empty update,
            // then block.
            send!(Vec::new());
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        "ProvideUSBDevices" => {
            // Reached via gRPC-Web (single request message);
            // native h2 and the websocket bridge feed the bidi
            // stream directly.
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !request.is_empty() {
                let _ = client_tx.send(request.clone()).await;
            }
            drop(client_tx);
            api_provide_usb_devices(engine.clone(), client_rx, tx.clone()).await
        }
        "StartSTUNTest" => return api_stun_test(&engine, &request, &tx).await,
        "StartNetworkQualityTest" => return api_network_quality_test(&engine, &request, &tx).await,
        "StartTailscalePing" | "DownloadTaildropFile" => {
            let tag = api_request_endpoint_tag(&request);
            match api_resolve_tailscale_provider(&engine, &tag) {
                Err((code, message)) => (code, message),
                Ok(()) if method=="DownloadTaildropFile" => (GRPC_NOT_FOUND,"file does not exist".into()),
                Ok(()) => (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         the tailscale endpoint runs via the tsnet sidecar, but this api surface is not wired to it"
                    ),
                ),
            }
        }
        "StartTailscaleSSHSession" | "SendTaildropFiles" => {
            // Bidi streams reached via gRPC-Web (single
            // request message, then client EOF); native h2
            // and the websocket bridge feed the bidi stream
            // directly (api_tailscale.rs).
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !request.is_empty() {
                let _ = client_tx.send(request.clone()).await;
            }
            drop(client_tx);
            api_bidi_produce(engine.clone(), method.clone(), client_rx, tx.clone()).await
        }
        "Watch" => {
            // grpc.health.v1.Health/Watch: SERVING, then block.
            let mut out = Vec::new();
            pw::int32(&mut out, 1, 1);
            send!(out);
            api_sleep_or_closed(&tx, Duration::from_secs(3600)).await;
            (GRPC_OK, String::new())
        }
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
        ),
    }
}
