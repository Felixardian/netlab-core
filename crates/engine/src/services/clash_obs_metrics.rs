// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) async fn observability_events<W: tokio::io::AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut W,
        api: &option::ClashApiOptions,
        state: &Arc<ObservabilityState>,
        request: &Request,
        started: Instant,
    ) {
        let heartbeat = match request.query.get("heartbeat") {
            None => Duration::from_secs(15),
            Some(text) => match option::parse_duration(text) {
                Some(duration)
                    if duration >= Duration::from_secs(1)
                        && duration <= Duration::from_secs(60) =>
                {
                    duration
                }
                _ => {
                    let body = obs_error_body(
                        "invalid_query_parameter",
                        "heartbeat must be between 1s and 1m",
                        Some("heartbeat"),
                        Some("1m"),
                    );
                    state.observe_api("events", 400, body.len(), started.elapsed());
                    self.respond(stream, api, 400, "application/json", &body, "")
                        .await;
                    return;
                }
            },
        };
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<ObsEvent>();
        state.subscribers.lock().unwrap().push(sender);
        state.sse_subscribers.fetch_add(1, Ordering::Relaxed);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n{}Transfer-Encoding: chunked\r\n\r\n",
            self.cors_headers(api)
        );
        let mut bytes = 0usize;
        let write_chunk = |chunk: &str| format!("{:x}\r\n{chunk}\r\n", chunk.len());
        let mut sequence = 0u64;
        if stream.write_all(head.as_bytes()).await.is_ok() {
            let retry = "retry: 3000\n\n";
            bytes += retry.len();
            let _ = stream.write_all(write_chunk(retry).as_bytes()).await;
            let _ = stream.flush().await;
            loop {
                tokio::select! {
                    event = receiver.recv() => {
                        let Some(event) = event else { break };
                        sequence += 1;
                        state.sse_events.fetch_add(1, Ordering::Relaxed);
                        let data = serde_json::to_string(&state.connection_json(&event.info))
                            .unwrap_or_default();
                        let frame = format!("id: {sequence}\nevent: {}\ndata: {data}\n\n", event.kind);
                        bytes += frame.len();
                        if stream.write_all(write_chunk(&frame).as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(heartbeat) => {
                        let frame = ": keepalive\n\n";
                        bytes += frame.len();
                        if stream.write_all(write_chunk(frame).as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
        state.sse_subscribers.fetch_sub(1, Ordering::Relaxed);
        state.observe_api("events", 200, bytes, started.elapsed());
    }

    pub(crate) fn observability_metrics(&self, state: &ObservabilityState) -> String {
        let (up, down) = self.traffic_totals();
        let mut out = String::new();
        let mut series = |help: &str, name: &str, kind: &str, lines: Vec<String>| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
            for line in lines {
                out.push_str(&line);
                out.push('\n');
            }
        };
        series(
            "Build information for the running sing-box instance.",
            "singbox_build_info",
            "gauge",
            vec![format!(
                "singbox_build_info{{version=\"{}\",go_version=\"{}\",os=\"{}\",arch=\"{}\"}} 1",
                concat!("sing-box-rust ", env!("CARGO_PKG_VERSION")),
                // Official: runtime.Version(). No Go runtime
                // here; state the Rust build + build rustc.
                prom_escape(&build_go_version_label()),
                std::env::consts::OS,
                std::env::consts::ARCH,
            )],
        );
        series(
            "Time since the observability service started.",
            "singbox_uptime_seconds",
            "gauge",
            vec![format!(
                "singbox_uptime_seconds {:.3}",
                state.started_at.elapsed().as_secs_f64()
            )],
        );
        series(
            "Memory obtained from the OS and currently retained by the Go runtime.",
            "singbox_memory_bytes",
            "gauge",
            vec![format!("singbox_memory_bytes {}", process_memory_bytes())],
        );
        series(
            "Current number of goroutines.",
            "singbox_goroutines",
            "gauge",
            vec![format!("singbox_goroutines {}", process_thread_count())],
        );
        series(
            "Current number of active tracked connections.",
            "singbox_connections_active",
            "gauge",
            vec![format!(
                "singbox_connections_active {}",
                self.tunnel.connections.lock().unwrap().len()
            )],
        );
        series(
            "Tracked connections opened since the observability service started.",
            "singbox_connections_total",
            "counter",
            vec![format!(
                "singbox_connections_total {}",
                state.connections_total.load(Ordering::Relaxed)
            )],
        );
        series(
            "Bytes uploaded since sing-box started.",
            "singbox_traffic_upload_bytes_total",
            "counter",
            vec![format!("singbox_traffic_upload_bytes_total {up}")],
        );
        series(
            "Bytes downloaded since sing-box started.",
            "singbox_traffic_download_bytes_total",
            "counter",
            vec![format!("singbox_traffic_download_bytes_total {down}")],
        );
        series(
            "Closed connections currently retained in memory.",
            "singbox_recent_connections",
            "gauge",
            vec![format!(
                "singbox_recent_connections {}",
                self.recent_in_window(state.recent_ttl).len()
            )],
        );
        series(
            "Configured maximum number of closed connections retained in memory.",
            "singbox_recent_connections_capacity",
            "gauge",
            vec![format!(
                "singbox_recent_connections_capacity {}",
                state.recent_limit
            )],
        );
        let mut outbound: Vec<(String, Arc<OutboundStats>)> = state
            .outbound_stats
            .lock()
            .unwrap()
            .iter()
            .map(|(name, stats)| (name.clone(), stats.clone()))
            .collect();
        outbound.sort_by(|a, b| a.0.cmp(&b.0));
        let label = |name: &str| prom_escape(name);
        series(
            "Current active connections grouped by outbound chain.",
            "singbox_outbound_connections_active",
            "gauge",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_connections_active{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.active.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Connections opened since observability started grouped by outbound chain.",
            "singbox_outbound_connections_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_connections_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.total.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Bytes uploaded grouped by outbound chain.",
            "singbox_outbound_upload_bytes_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_upload_bytes_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.upload.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        series(
            "Bytes downloaded grouped by outbound chain.",
            "singbox_outbound_download_bytes_total",
            "counter",
            outbound
                .iter()
                .map(|(name, stats)| {
                    format!(
                        "singbox_outbound_download_bytes_total{{outbound=\"{}\"}} {}",
                        label(name),
                        stats.download.load(Ordering::Relaxed)
                    )
                })
                .collect(),
        );
        for kind in ["network", "inbound"] {
            let mut rows: Vec<(String, Arc<DimensionStats>)> = state
                .dimension_stats
                .lock()
                .unwrap()
                .iter()
                .filter(|((row_kind, name), _)| row_kind == kind && !name.is_empty())
                .map(|((_, name), stats)| (name.clone(), stats.clone()))
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            series(
                &format!("Current active connections grouped by {kind}."),
                &format!("singbox_{kind}_connections_active"),
                "gauge",
                rows.iter()
                    .map(|(name, stats)| {
                        format!(
                            "singbox_{kind}_connections_active{{{kind}=\"{}\"}} {}",
                            label(name),
                            stats.active.load(Ordering::Relaxed)
                        )
                    })
                    .collect(),
            );
            series(
                &format!("Connections opened since observability started grouped by {kind}."),
                &format!("singbox_{kind}_connections_total"),
                "counter",
                rows.iter()
                    .map(|(name, stats)| {
                        format!(
                            "singbox_{kind}_connections_total{{{kind}=\"{}\"}} {}",
                            label(name),
                            stats.total.load(Ordering::Relaxed)
                        )
                    })
                    .collect(),
            );
        }
        let mut delays: Vec<(String, u16)> = Vec::new();
        for members in self.group.manual_delays.lock().unwrap().values() {
            for (tag, delay) in members {
                delays.push((tag.clone(), *delay));
            }
        }
        delays.sort();
        delays.dedup();
        series(
            "Latest URL test delay for an outbound.",
            "singbox_outbound_urltest_delay_milliseconds",
            "gauge",
            delays
                .iter()
                .map(|(tag, delay)| {
                    format!(
                        "singbox_outbound_urltest_delay_milliseconds{{outbound=\"{}\"}} {delay}",
                        label(tag)
                    )
                })
                .collect(),
        );
        let mut timestamps: Vec<(String, i64)> = self
            .group
            .urltest_history
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(tag, entry)| entry.map(|(unix_ms, _)| (tag.clone(), unix_ms / 1000)))
            .collect();
        timestamps.sort();
        series(
            "Unix timestamp of the latest outbound URL test.",
            "singbox_outbound_urltest_timestamp_seconds",
            "gauge",
            timestamps
                .iter()
                .map(|(tag, seconds)| {
                    format!(
                        "singbox_outbound_urltest_timestamp_seconds{{outbound=\"{}\"}} {seconds}",
                        label(tag)
                    )
                })
                .collect(),
        );
        let mut api_rows: Vec<_> = state
            .api_metrics
            .lock()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        api_rows.sort();
        series(
            "Observability API requests grouped by endpoint and HTTP status.",
            "singbox_observability_http_requests_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (count, _, _))| {
                    format!(
                        "singbox_observability_http_requests_total{{endpoint=\"{}\",status=\"{status}\"}} {count}",
                        label(endpoint)
                    )
                })
                .collect(),
        );
        series(
            "Observability API response bytes grouped by endpoint and HTTP status.",
            "singbox_observability_http_response_bytes_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (_, bytes, _))| {
                    format!(
                        "singbox_observability_http_response_bytes_total{{endpoint=\"{}\",status=\"{status}\"}} {bytes}",
                        label(endpoint)
                    )
                })
                .collect(),
        );
        series(
            "Total observability API request duration grouped by endpoint and HTTP status.",
            "singbox_observability_http_request_duration_seconds_total",
            "counter",
            api_rows
                .iter()
                .map(|((endpoint, status), (_, _, duration))| {
                    format!(
                        "singbox_observability_http_request_duration_seconds_total{{endpoint=\"{}\",status=\"{status}\"}} {:.6}",
                        label(endpoint),
                        duration.as_secs_f64()
                    )
                })
                .collect(),
        );
        series(
            "Current observability event stream subscribers.",
            "singbox_observability_sse_subscribers",
            "gauge",
            vec![format!(
                "singbox_observability_sse_subscribers {}",
                state.sse_subscribers.load(Ordering::Relaxed)
            )],
        );
        series(
            "Connection events sent to observability event stream subscribers.",
            "singbox_observability_sse_events_total",
            "counter",
            vec![format!(
                "singbox_observability_sse_events_total {}",
                state.sse_events.load(Ordering::Relaxed)
            )],
        );
        out
    }
}
