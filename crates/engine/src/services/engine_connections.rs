// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) fn new_connection_info(
        &self,
        target: &Target,
        network: &str,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<ConnectionInfo> {
        let seq = self.tunnel.connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("{seq:016x}");
        let inbound_type = self
            .options
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == target.inbound)
            .map(|inbound| inbound.type_name().to_string())
            .unwrap_or_default();
        // trafficcontrol Chain: groups resolved during the
        // dial, leaf last (route/route.go OutboundChain).
        let mut chain = adapter::group_chain_snapshot();
        if chain.last().map(String::as_str) != Some(leaf) {
            chain.push(leaf.to_string());
        }
        let rule = matched_rule.and_then(|index| {
            self.options.route.rules.get(index).map(|rule| {
                format!(
                    "{} => {}",
                    rule_string(rule),
                    route_action_string(rule.action())
                )
            })
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Arc::new(ConnectionInfo {
            id,
            seq: seq as u32,
            created: Instant::now(),
            inbound: target.inbound.clone(),
            network: network.to_string(),
            host: target.host.clone(),
            destination_port: target.port,
            source: target
                .meta
                .source_ip
                .map(|ip| match target.meta.source_port {
                    Some(port) => format!("{ip}:{port}"),
                    None => ip.to_string(),
                }),
            outbound: leaf.to_string(),
            start_unix: now_ms / 1000,
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            inbound_type,
            source_ip: target.meta.source_ip,
            source_port: target.meta.source_port,
            destination_ip: target
                .meta
                .destination_ips
                .first()
                .copied()
                .or_else(|| target.host.parse().ok()),
            domain: if target.host.parse::<std::net::IpAddr>().is_ok() {
                target.meta.sniffed_domain.clone().unwrap_or_default()
            } else {
                target.host.clone()
            },
            sniff_host: target.meta.sniffed_domain.clone().unwrap_or_default(),
            process_path: target.meta.process_path.clone().unwrap_or_default(),
            package_name: target.meta.package_name.clone().unwrap_or_default(),
            user: target
                .meta
                .user
                .clone()
                .or_else(|| target.meta.auth_user.clone())
                .unwrap_or_default(),
            user_id: target.meta.user_id,
            source_mac: target.meta.source_mac_address.clone().unwrap_or_default(),
            source_hostname: target.meta.source_hostname.clone().unwrap_or_default(),
            outbound_type: self
                .outbound_type_name(leaf)
                .map(|name| name.to_ascii_lowercase())
                .unwrap_or_default(),
            chain,
            rule,
            start_unix_ms: now_ms,
            closed_unix_ms: AtomicU64::new(0),
        })
    }

    /// Register a tracked connection: active table,
    /// observability open event/statistics, and the extra
    /// counters (v2ray stats + observability outbound bytes).
    pub(crate) fn register_connection(
        &self,
        info: &Arc<ConnectionInfo>,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        self.tunnel
            .connections
            .lock()
            .unwrap()
            .insert(info.id.clone(), info.clone());
        let (mut extra_up, mut extra_down) = self.stats_counters_for(target, leaf);
        if let Some(observability) = self.observability_state() {
            let (up, down) = observability.connection_opened(info);
            extra_up.push(up);
            extra_down.push(down);
        }
        (extra_up, extra_down)
    }

    pub(crate) fn unregister_connection(&self, info: &Arc<ConnectionInfo>) {
        self.tunnel.connections.lock().unwrap().remove(&info.id);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        info.closed_unix_ms.store(now_ms.max(1), Ordering::Relaxed);
        // trafficcontrol closed-connection retention: default
        // limit 1000 with no TTL; observability overrides
        // both (manager.go Start). Retained even without
        // observability so enabling it later in the same
        // process is not required for recent history.
        let (limit, ttl) = match self.observability_state() {
            Some(observability) => (observability.recent_limit, Some(observability.recent_ttl)),
            None => (1000, None),
        };
        {
            let mut recent = self.tunnel.recent_connections.lock().unwrap();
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
        if let Some(observability) = self.observability_state() {
            observability.connection_closed(info);
        }
    }

    /// daemon SetGroupExpand persistence (cache_file
    /// group_expand bucket).
    pub(crate) fn store_group_expand(&self, group: &str, expand: bool) {
        if let Some(cache) = self.cache_file() {
            cache.store_group_expand(group, expand);
        }
    }

    pub(crate) fn load_group_expand(&self, group: &str) -> Option<bool> {
        let cache = self.cache_file()?;
        let (expand, loaded) = cache.load_group_expand(group);
        loaded.then_some(expand)
    }

    pub(crate) fn observability_state(&self) -> Option<Arc<ObservabilityState>> {
        self.service.observability.lock().unwrap().clone()
    }

    /// Wrap a dialed stream with traffic counting + connection
    /// tracking (official trafficcontrol.Manager tracker).
    pub(crate) fn track_connection(
        self: &Arc<Self>,
        stream: BoxStream,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> BoxStream {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        // protocol inbound logger: tag inbound/<type>[<tag>],
        // connection id prefix, "inbound connection to <dst>".
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!("inbound connection to {}:{}", target.host, target.port),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        Box::pin(CountingStream {
            inner: stream,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.tunnel.traffic_up.clone(),
            total_down: self.tunnel.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            })),
        })
    }

    /// v2ray_api counters for one connection
    /// (experimental/v2rayapi/stats.go RoutedConnection):
    /// a category counts only when its tag is non-empty and
    /// listed; empty allow-lists count nothing.
    pub(crate) fn stats_counters_for(
        &self,
        target: &Target,
        leaf: &str,
    ) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return (Vec::new(), Vec::new());
        };
        if !api.stats_enabled {
            return (Vec::new(), Vec::new());
        }
        let mut names = Vec::new();
        if !target.inbound.is_empty() && api.stats_inbounds.contains(&target.inbound) {
            names.push(format!("inbound>>>{}", target.inbound));
        }
        if !leaf.is_empty() && api.stats_outbounds.iter().any(|t| t == leaf) {
            names.push(format!("outbound>>>{leaf}"));
        }
        // stats.go RoutedConnection counts metadata.User
        // (the authenticated inbound user name), not AuthUser.
        if let Some(user) = &target.meta.user {
            if !user.is_empty() && api.stats_users.contains(user) {
                names.push(format!("user>>>{user}"));
            }
        }
        let up = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>uplink")))
            .collect();
        let down = names
            .iter()
            .map(|name| self.stat_counter(&format!("{name}>>>traffic>>>downlink")))
            .collect();
        (up, down)
    }

    /// Wrap a routed UDP packet connection with traffic
    /// counting + connection tracking (status/connections
    /// totals include UDP, like upstream trafficcontrol).
    pub(crate) fn track_packet_connection(
        self: &Arc<Self>,
        conn: adapter::PacketConn,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> adapter::PacketConn {
        let info = self.new_connection_info(target, "udp", leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound packet connection to {}:{}",
                target.host, target.port
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        let weak = Arc::downgrade(self);
        let info_on_drop = info.clone();
        Arc::new(CountingPacket {
            inner: conn,
            upload: info.upload.clone(),
            download: info.download.clone(),
            total_up: self.tunnel.traffic_up.clone(),
            total_down: self.tunnel.traffic_down.clone(),
            extra_up,
            extra_down,
            closed: info.closed.clone(),
            on_drop: Mutex::new(Some(Box::new(move || {
                if let Some(engine) = weak.upgrade() {
                    engine.unregister_connection(&info_on_drop);
                }
            }))),
        })
    }

    /// Create + register a flow tracker for a pre-match
    /// packet-forwarded flow.
    pub(crate) fn new_flow_tracker(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Arc<dyn adapter::FlowTracker> {
        let info = self.new_connection_info(target, &target.network, leaf, matched_rule);
        self.logger.log_with_id(
            LogLevel::Info,
            &format!("inbound/{}[{}]", info.inbound_type, info.inbound),
            info.seq,
            info.created,
            format!(
                "inbound {} flow to {}:{}",
                target.network, target.host, target.port
            ),
        );
        let (extra_up, extra_down) = self.register_connection(&info, target, leaf);
        Arc::new(EngineFlowTracker {
            engine: Arc::downgrade(self),
            info,
            extra_up,
            extra_down,
            total_up: self.tunnel.traffic_up.clone(),
            total_down: self.tunnel.traffic_down.clone(),
            interrupt: Mutex::new(None),
            handle: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}
