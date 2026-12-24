// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- experimental.observability ----

pub(crate) type ApiMetricsMap = HashMap<(String, u16), (u64, u64, Duration)>;

pub struct ObservabilityState {
    pub recent_limit: usize,
    pub recent_ttl: Duration,
    pub(crate) top_k: usize,
    pub(crate) expose_sensitive: bool,
    pub(crate) started_at: Instant,
    pub(crate) connections_total: AtomicU64,
    pub(crate) outbound_stats: Mutex<HashMap<String, Arc<OutboundStats>>>,
    pub(crate) dimension_stats: Mutex<HashMap<(String, String), Arc<DimensionStats>>>,
    pub(crate) api_metrics: Mutex<ApiMetricsMap>,
    pub(crate) sse_subscribers: std::sync::atomic::AtomicI64,
    pub(crate) sse_events: AtomicU64,
    pub(crate) subscribers: Mutex<Vec<tokio::sync::mpsc::Sender<ObsEvent>>>,
}

pub(crate) struct OutboundStats {
    pub(crate) total: AtomicU64,
    pub(crate) active: std::sync::atomic::AtomicI64,
    pub(crate) upload: Arc<AtomicU64>,
    pub(crate) download: Arc<AtomicU64>,
}

#[derive(Default)]
pub(crate) struct DimensionStats {
    pub(crate) total: AtomicU64,
    pub(crate) active: std::sync::atomic::AtomicI64,
}

#[derive(Clone)]
pub(crate) struct ObsEvent {
    pub(crate) kind: &'static str,
    pub(crate) info: Arc<ConnectionInfo>,
}

pub(crate) fn outbound_chain_name(info: &ConnectionInfo) -> String {
    if !info.chain.is_empty() {
        info.chain.join(" > ")
    } else if !info.outbound.is_empty() {
        info.outbound.clone()
    } else {
        "unknown".to_string()
    }
}

pub(crate) fn inbound_name(info: &ConnectionInfo) -> String {
    if info.inbound.is_empty() {
        info.inbound_type.clone()
    } else if info.inbound_type.is_empty() {
        info.inbound.clone()
    } else {
        format!("{}/{}", info.inbound_type, info.inbound)
    }
}

impl ObservabilityState {
    pub(crate) fn new(options: &common::ObservabilityOptions) -> ObservabilityState {
        // observability.New defaults (validation of the
        // maxima happens in unimplemented_services).
        ObservabilityState {
            recent_limit: if options.recent_connections <= 0 {
                1000
            } else {
                options.recent_connections as usize
            },
            recent_ttl: options
                .recent_ttl
                .as_deref()
                .and_then(common::parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(30 * 60)),
            top_k: if options.top_k_size <= 0 {
                100
            } else {
                options.top_k_size as usize
            },
            expose_sensitive: options.expose_sensitive,
            started_at: Instant::now(),
            connections_total: AtomicU64::new(0),
            outbound_stats: Mutex::new(HashMap::new()),
            dimension_stats: Mutex::new(HashMap::new()),
            api_metrics: Mutex::new(HashMap::new()),
            sse_subscribers: std::sync::atomic::AtomicI64::new(0),
            sse_events: AtomicU64::new(0),
            subscribers: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn outbound_stats(&self, name: &str) -> Arc<OutboundStats> {
        self.outbound_stats
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert_with(|| {
                Arc::new(OutboundStats {
                    total: AtomicU64::new(0),
                    active: std::sync::atomic::AtomicI64::new(0),
                    upload: Arc::new(AtomicU64::new(0)),
                    download: Arc::new(AtomicU64::new(0)),
                })
            })
            .clone()
    }

    pub(crate) fn dimension_stats(&self, kind: &str, name: &str) -> Arc<DimensionStats> {
        self.dimension_stats
            .lock()
            .unwrap()
            .entry((kind.to_string(), name.to_string()))
            .or_insert_with(|| Arc::new(DimensionStats::default()))
            .clone()
    }

    pub(crate) fn connection_opened(
        &self,
        info: &Arc<ConnectionInfo>,
    ) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        let stats = self.outbound_stats(&outbound_chain_name(info));
        stats.total.fetch_add(1, Ordering::Relaxed);
        stats.active.fetch_add(1, Ordering::Relaxed);
        for (kind, name) in [
            ("network", info.network.clone()),
            ("inbound", inbound_name(info)),
        ] {
            let stats = self.dimension_stats(kind, &name);
            stats.total.fetch_add(1, Ordering::Relaxed);
            stats.active.fetch_add(1, Ordering::Relaxed);
        }
        self.publish(ObsEvent {
            kind: "open",
            info: info.clone(),
        });
        (stats.upload.clone(), stats.download.clone())
    }

    pub(crate) fn connection_closed(&self, info: &Arc<ConnectionInfo>) {
        self.outbound_stats(&outbound_chain_name(info))
            .active
            .fetch_sub(1, Ordering::Relaxed);
        for (kind, name) in [
            ("network", info.network.clone()),
            ("inbound", inbound_name(info)),
        ] {
            self.dimension_stats(kind, &name)
                .active
                .fetch_sub(1, Ordering::Relaxed);
        }
        self.publish(ObsEvent {
            kind: "close",
            info: info.clone(),
        });
    }

    pub(crate) fn publish(&self, event: ObsEvent) {
        let mut subscribers = self.subscribers.lock().unwrap();
        // Bounded subscriber queues: a slow SSE consumer
        // drops events instead of queueing unboundedly;
        // only closed subscribers are removed.
        subscribers.retain(|sender| {
            !matches!(
                sender.try_send(event.clone()),
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
            )
        });
    }

    pub(crate) fn observe_api(
        &self,
        endpoint: &str,
        status: u16,
        bytes: usize,
        duration: Duration,
    ) {
        let mut metrics = self.api_metrics.lock().unwrap();
        let entry = metrics
            .entry((endpoint.to_string(), status))
            .or_insert((0, 0, Duration::ZERO));
        entry.0 += 1;
        entry.1 += bytes as u64;
        entry.2 += duration;
    }

    /// observability/manager.go connectionFromMetadata.
    pub(crate) fn connection_json(&self, info: &ConnectionInfo) -> Value {
        let mut out = Map::new();
        out.insert("id".into(), json!(info.id));
        out.insert("network".into(), json!(info.network));
        let inbound = inbound_name(info);
        if !inbound.is_empty() {
            out.insert("inbound".into(), json!(inbound));
        }
        if self.expose_sensitive {
            if let Some(ip) = info.source_ip {
                out.insert("sourceIP".into(), json!(ip.to_string()));
            }
            if let Some(port) = info.source_port.filter(|port| *port != 0) {
                out.insert("sourcePort".into(), json!(port));
            }
            if !info.source_mac.is_empty() {
                out.insert("sourceMAC".into(), json!(info.source_mac));
            }
            if !info.source_hostname.is_empty() {
                out.insert("sourceHostname".into(), json!(info.source_hostname));
            }
            if let Some(ip) = info.destination_ip {
                out.insert("destinationIP".into(), json!(ip.to_string()));
            }
        }
        if info.destination_port != 0 {
            out.insert("destinationPort".into(), json!(info.destination_port));
        }
        if self.expose_sensitive {
            if !info.domain.is_empty() {
                out.insert("domain".into(), json!(info.domain));
            }
            let process = if !info.process_path.is_empty() {
                info.process_path.clone()
            } else {
                info.package_name.clone()
            };
            if !process.is_empty() {
                out.insert("process".into(), json!(process));
            }
            if !info.user.is_empty() {
                out.insert("user".into(), json!(info.user));
            }
        }
        if !info.outbound.is_empty() {
            out.insert("outbound".into(), json!(info.outbound));
        }
        if !info.outbound_type.is_empty() {
            out.insert("outboundType".into(), json!(info.outbound_type));
        }
        if !info.chain.is_empty() {
            out.insert("chain".into(), json!(info.chain));
        }
        if self.expose_sensitive {
            out.insert(
                "rule".into(),
                json!(info.rule.clone().unwrap_or_else(|| "final".into())),
            );
        }
        out.insert("startedAt".into(), json!(rfc3339_ms(info.start_unix_ms)));
        let closed = info.closed_unix_ms.load(Ordering::Relaxed);
        if closed != 0 {
            out.insert("closedAt".into(), json!(rfc3339_ms(closed)));
        }
        out.insert("upload".into(), json!(info.upload.load(Ordering::Relaxed)));
        out.insert(
            "download".into(),
            json!(info.download.load(Ordering::Relaxed)),
        );
        Value::Object(out)
    }
}
