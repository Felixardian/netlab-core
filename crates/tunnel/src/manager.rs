//! Tunnel domain state and assembly.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/tun/inbound.go` JudgeFlow + `route/route.go`
//!   PreMatch (see `flow.rs`); sing-tun flow dispatch/NAT
//!   (see `tun_dispatch.rs`, `tun.rs`).
//! - `route/route.go` routeConnection /
//!   routePacketConnection and `common/trafficcontrol`
//!   connection tracking (see `data_plane.rs`,
//!   `connection.rs`).
//! - `protocol/bridge/` packet-forward backends (see
//!   `bridge.rs`); sing-tun `ping/destination.go` ICMP
//!   echo (see `ping.rs`); endpoint registry lifecycle
//!   (see `endpoint.rs`).

use crate::connection::ConnectionInfo;
use crate::host::TunnelHost;
use crate::udp::UdpSessions;
use adapter::FlowPort;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Tunnel domain state (Phase 3a TunnelState, 9 fields,
/// moved whole in Phase 3f) plus the injected
/// configuration snapshot and host contract. The engine
/// owns the manager and injects itself weakly as
/// [`TunnelHost`]; detached work that formerly captured
/// `Arc<Engine>` (async VPN connect loops, route
/// address-set polling) holds the host strong for its
/// lifetime, preserving the old keep-alive semantics,
/// while the auto-redirect judge closure holds the
/// manager weakly and errors on shutdown, as the former
/// weak-engine closure did.
pub struct TunnelManager {
    pub(crate) udp_sessions: Arc<UdpSessions>,
    pub(crate) connections: Mutex<HashMap<String, Arc<ConnectionInfo>>>,
    pub(crate) connection_seq: AtomicU64,
    // Published at the table mutation, not at ID allocation. A leave
    // followed by a join can keep the count and both byte totals equal.
    connection_revision: AtomicU64,
    pub(crate) traffic_up: Arc<AtomicU64>,
    pub(crate) traffic_down: Arc<AtomicU64>,
    /// v2ray_api stats counters by v2ray counter name.
    pub(crate) stats_counters: Mutex<HashMap<String, Arc<AtomicU64>>>,
    /// Closed connections retained for observability
    /// recent queries (trafficcontrol closedConnections).
    pub(crate) recent_connections: Mutex<VecDeque<Arc<ConnectionInfo>>>,
    /// Bridge outbound backends by tag (protocol/bridge),
    /// started before TUN inbounds.
    pub(crate) bridge_ports: Mutex<HashMap<String, Arc<dyn FlowPort>>>,
    pub(crate) bridge_started: Mutex<bool>,
    /// Configuration snapshot injected at assembly
    /// (transitional option dependency, registered in
    /// Cargo.toml; same shape as the route manager's
    /// snapshot): tun inbounds, bridge outbounds,
    /// endpoints and route udp_timeout rules are scanned
    /// from it, provider-dynamic nodes cross the host
    /// contract instead.
    pub(crate) options: Arc<common::Options>,
    host: Mutex<Option<Weak<dyn TunnelHost>>>,
    /// Lazy endpoint startup single-flight + wait-for graph
    /// (adapter/endpoint/startup.go StartupCoordinator /
    /// StartupGraph): cold-start dials trigger or await the
    /// one shared start instead of serializing on the
    /// registry lock across construction.
    pub(crate) endpoint_starts: Mutex<crate::endpoint::EndpointStarts>,
    /// Self weak reference for the
    /// `adapter::TunnelDataPlane` trait entry points
    /// (inherent data-plane methods take Arc<Self> for
    /// GROUP_CHAIN scoping, as the former Engine methods
    /// did).
    self_weak: Mutex<Weak<TunnelManager>>,
}

impl TunnelManager {
    /// Assemble the tunnel domain from the configuration
    /// snapshot.
    pub fn new(options: Arc<common::Options>) -> Arc<Self> {
        let manager = Arc::new(Self {
            udp_sessions: Arc::new(UdpSessions::new()),
            connections: Mutex::new(HashMap::new()),
            connection_seq: AtomicU64::new(0),
            connection_revision: AtomicU64::new(0),
            traffic_up: Arc::new(AtomicU64::new(0)),
            traffic_down: Arc::new(AtomicU64::new(0)),
            stats_counters: Mutex::new(HashMap::new()),
            recent_connections: Mutex::new(VecDeque::new()),
            bridge_ports: Mutex::new(HashMap::new()),
            bridge_started: Mutex::new(false),
            options,
            host: Mutex::new(None),
            endpoint_starts: Mutex::new(crate::endpoint::EndpointStarts::default()),
            self_weak: Mutex::new(Weak::new()),
        });
        *manager.self_weak.lock().unwrap() = Arc::downgrade(&manager);
        manager
    }

    /// Upgrade the self weak reference (data-plane trait
    /// entry points).
    pub(crate) fn arc_self(&self) -> Result<Arc<Self>, common::CoreError> {
        self.self_weak
            .lock()
            .unwrap()
            .upgrade()
            .ok_or_else(|| common::msg("tunnel manager is gone"))
    }

    /// Install the host contract. Called by the engine
    /// once, immediately after its own Arc exists and
    /// before inline providers load, so no tunnel work
    /// can observe a manager without a host.
    pub fn set_host(&self, host: Weak<dyn TunnelHost>) {
        // UDP ingress budget follows the same oom-killer
        // memory-pressure source as the TUN stacks.
        if let Some(host) = host.upgrade() {
            self.udp_sessions.set_pressure_source(host.oom_pressure());
        }
        *self.host.lock().unwrap() = Some(host);
    }

    /// The host contract. Panics only if the engine was
    /// dropped while detached tunnel work still runs
    /// without holding the host strong — every detached
    /// capture site holds it, as the former Arc<Engine>
    /// captures did.
    pub fn host(&self) -> Arc<dyn TunnelHost> {
        self.host_opt()
            .expect("tunnel manager used after engine dropped")
    }

    pub(crate) fn host_opt(&self) -> Option<Arc<dyn TunnelHost>> {
        self.host.lock().unwrap().as_ref().and_then(Weak::upgrade)
    }

    pub(crate) fn host_weak(&self) -> Weak<dyn TunnelHost> {
        self.host
            .lock()
            .unwrap()
            .clone()
            .expect("tunnel manager used before host installed")
    }

    /// Run `future` with the engine's per-box scope
    /// current (former Engine::scoped). The host is held
    /// strong for the whole future, as the former
    /// Arc<Engine> entry points kept the engine alive.
    pub(crate) async fn scoped<T>(
        &self,
        future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> T {
        let host = self.host();
        let scope = host.scope();
        runtime::with_engine_scope(
            scope,
            Box::pin(async move {
                let _host = host;
                future.await
            }),
        )
        .await
    }

    /// Tagged log point (former Engine::log_tagged shape).
    pub fn log_tagged(&self, level: common::LogLevel, tag: &str, message: impl Into<String>) {
        self.host().log_tagged(level, tag, message.into());
    }

    pub fn log_enabled(&self, level: common::LogLevel) -> bool {
        self.host().log_enabled(level)
    }

    /// Filter first, format only when emitted.
    pub fn log_tagged_lazy(
        &self,
        level: common::LogLevel,
        tag: &str,
        message: impl FnOnce() -> String,
    ) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }

    // -- Connection statistics (service read surface) --

    /// Next connection sequence number (trafficcontrol
    /// log ID), starting at 1.
    pub fn next_connection_seq(&self) -> u64 {
        self.connection_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Register a tracked connection in the active table.
    pub fn insert_connection(&self, info: Arc<ConnectionInfo>) {
        let mut active = self.connections.lock().unwrap();
        active.insert(info.id.clone(), info);
        self.connection_revision.fetch_add(1, Ordering::Relaxed);
    }

    /// Remove a tracked connection from the active table,
    /// stamp its closed time, and retain it in the recent
    /// ring (trafficcontrol closed-connection retention:
    /// `limit` entries, TTL pruning by closed time when
    /// set), in the former unregister order.
    pub fn finish_connection(
        &self,
        info: &Arc<ConnectionInfo>,
        limit: usize,
        ttl: Option<Duration>,
        now_ms: u64,
    ) {
        // trafficcontrol.Manager.leave: remove once. A delayed close
        // must not retire a replacement registered under the same ID.
        let mut active = self.connections.lock().unwrap();
        if !active
            .get(&info.id)
            .is_some_and(|current| Arc::ptr_eq(current, info))
        {
            return;
        }
        active.remove(&info.id);
        self.connection_revision.fetch_add(1, Ordering::Relaxed);
        drop(active);
        info.closed_unix_ms.store(now_ms.max(1), Ordering::Relaxed);
        let mut recent = self.recent_connections.lock().unwrap();
        recent.push_back(info.clone());
        if let Some(ttl) = ttl {
            let cutoff = now_ms.saturating_sub(ttl.as_millis() as u64);
            while recent
                .front()
                .is_some_and(|old| old.closed_unix_ms.load(Ordering::Relaxed) < cutoff)
            {
                recent.pop_front();
            }
        }
        while recent.len() > limit {
            recent.pop_front();
        }
    }

    /// Pair the revision with the count under the same table lock.
    pub fn connection_summary(&self) -> (usize, u64) {
        let active = self.connections.lock().unwrap();
        (
            active.len(),
            self.connection_revision.load(Ordering::Relaxed),
        )
    }

    pub fn connection_count(&self) -> usize {
        self.connections.lock().unwrap().len()
    }

    /// Active connections snapshot (Arc clones; the
    /// records' counters stay live).
    pub fn connections_snapshot(&self) -> Vec<Arc<ConnectionInfo>> {
        self.connections.lock().unwrap().values().cloned().collect()
    }

    /// Recent (closed) connections snapshot, oldest
    /// first.
    pub fn recent_connections_snapshot(&self) -> Vec<Arc<ConnectionInfo>> {
        self.recent_connections
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect()
    }

    pub fn connection(&self, id: &str) -> Option<Arc<ConnectionInfo>> {
        self.connections.lock().unwrap().get(id).cloned()
    }

    /// Close one tracked connection by id; false when
    /// unknown.
    pub fn close_connection(&self, id: &str) -> bool {
        match self.connections.lock().unwrap().get(id) {
            Some(info) => {
                info.request_close();
                true
            }
            None => false,
        }
    }

    pub fn close_all_connections(&self) {
        for info in self.connections.lock().unwrap().values() {
            info.request_close();
        }
    }

    /// Global traffic totals (upload, download).
    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.traffic_up.load(Ordering::Relaxed),
            self.traffic_down.load(Ordering::Relaxed),
        )
    }

    /// Global traffic counter handles for counting
    /// wrappers (upload, download).
    pub fn traffic_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        (self.traffic_up.clone(), self.traffic_down.clone())
    }

    /// v2ray_api counter by name, created on first use.
    pub fn stat_counter(&self, name: &str) -> Arc<AtomicU64> {
        self.stats_counters
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone()
    }

    pub fn stat_counter_existing(&self, name: &str) -> Option<Arc<AtomicU64>> {
        self.stats_counters.lock().unwrap().get(name).cloned()
    }

    pub fn stats_counters_snapshot(&self) -> Vec<(String, Arc<AtomicU64>)> {
        self.stats_counters
            .lock()
            .unwrap()
            .iter()
            .map(|(name, counter)| (name.clone(), counter.clone()))
            .collect()
    }

    pub fn udp_session_count(&self) -> usize {
        self.udp_sessions.count()
    }

    /// UDP NAT session-table estimate (see
    /// `UdpSessions::state_estimate`).
    pub fn udp_state_estimate(&self) -> usize {
        self.udp_sessions.state_estimate()
    }

    /// One tracked connection record's estimate; the
    /// relay streams behind an active record are not part
    /// of the record and are excluded.
    fn record_estimate(info: &ConnectionInfo) -> usize {
        std::mem::size_of::<ConnectionInfo>()
                + info.id.capacity()
                + info.inbound.capacity()
                + info.network.capacity()
                + info.host.capacity()
                + info.source.as_ref().map_or(0, |s| s.capacity())
                + info.outbound.capacity()
                + info.inbound_type.capacity()
                + info.domain.capacity()
                + info.sniff_host.capacity()
                + info.process_path.capacity()
                + info.package_name.capacity()
                + info.user.capacity()
                + info.source_mac.capacity()
                + info.source_hostname.capacity()
                + info.outbound_type.capacity()
                + info.chain.capacity() * std::mem::size_of::<String>()
                + info
                    .chain
                    .iter()
                    .map(|tag| tag.capacity())
                    .sum::<usize>()
                + info.rule.as_ref().map_or(0, |rule| rule.capacity())
                // Arc allocations for the shared counters /
                // close flag (Notify internals excluded).
                + std::mem::size_of::<std::sync::atomic::AtomicU64>() * 2
                + std::mem::size_of::<std::sync::atomic::AtomicBool>()
    }

    /// Tracked connection-record estimate
    /// (`service.memoryStats` connectionRecordsEstimate):
    /// active table + retained recent (closed) records.
    pub fn connection_records_estimate(&self) -> usize {
        let connections = self.connections.lock().unwrap();
        let mut total = connections.capacity()
            * (std::mem::size_of::<(String, Arc<ConnectionInfo>)>() + 1)
            + connections
                .iter()
                .map(|(id, info)| id.capacity() + Self::record_estimate(info))
                .sum::<usize>();
        drop(connections);
        let recent = self.recent_connections.lock().unwrap();
        total += recent.capacity() * std::mem::size_of::<Arc<ConnectionInfo>>()
            + recent
                .iter()
                .map(|info| Self::record_estimate(info))
                .sum::<usize>();
        total
    }

    /// Drop retained closed-connection records
    /// (`service.clearMemoryCaches`); active connections
    /// are untouched. Returns (records dropped, their
    /// estimate before dropping, excluding the active
    /// table). Records still referenced elsewhere (an
    /// in-flight observability snapshot) live until that
    /// reference drops.
    pub fn clear_recent_connections(&self) -> (usize, usize) {
        self.cleanup_recent_connections(None)
    }

    /// A GC pass honors the observability window. Explicit clear or no
    /// window releases every closed record, never the lifetime counters.
    pub fn cleanup_recent_connections(&self, cutoff_ms: Option<u64>) -> (usize, usize) {
        let mut recent = self.recent_connections.lock().unwrap();
        let before = recent.len();
        let capacity = recent.capacity();
        let mut bytes = 0;
        recent.retain(|info| {
            if cutoff_ms.is_some_and(|cutoff| info.closed_unix_ms.load(Ordering::Relaxed) >= cutoff)
            {
                true
            } else {
                bytes += Self::record_estimate(info);
                false
            }
        });
        recent.shrink_to_fit();
        bytes +=
            capacity.saturating_sub(recent.capacity()) * std::mem::size_of::<Arc<ConnectionInfo>>();
        (before - recent.len(), bytes)
    }
}
